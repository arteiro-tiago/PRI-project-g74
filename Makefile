VENV = venv
PYTHON = $(VENV)/bin/python
PIP = $(VENV)/bin/pip

SOLR_CONTAINER_NAME = my-solr
SOLR_PORT = 8983
COLLECTION_SIMPLE = cves_simple
COLLECTION_ADVANCED = cves_advanced
SCHEMA_SIMPLE = schema_simple.json
SCHEMA_ADVANCED = schema_advanced.json
JSON_FILE = final_cves.json
SOLR_IMAGE = solr:latest
QR_MODES = cwe llm combined

.PHONY: preparation setup install run clean solr-setup-m2 run-container create-collections configure-schemas populate-collections clean-solr build-thesaurus query-reformulation

preparation: setup install run

setup:
	@test -d $(VENV) || python3 -m venv $(VENV)

install: setup
	@$(PIP) install -r requirements.txt

run: install
	@$(PYTHON) src/nvd_collection.py
	@$(PYTHON) src/nvd_preparation.py
	@$(PYTHON) src/ghad_collection.py
	@$(PYTHON) src/ghad_preparation.py

clean:
	rm -rf $(VENV) __pycache__ *.pyc

# M2: both lexical collections (simple + advanced).
solr-setup-m2: run-container create-collections configure-schemas populate-collections

run-container:
	@if [ $$(docker ps -a -q -f name=^/$(SOLR_CONTAINER_NAME)$$ | wc -l) -eq 0 ]; then \
		echo "Creating and starting new Solr container '$(SOLR_CONTAINER_NAME)'..."; \
		docker run -d -p $(SOLR_PORT):8983 --name $(SOLR_CONTAINER_NAME) $(SOLR_IMAGE); \
	elif [ $$(docker ps -q -f name=^/$(SOLR_CONTAINER_NAME)$$ | wc -l) -eq 0 ]; then \
		echo "Starting existing Solr container '$(SOLR_CONTAINER_NAME)'..."; \
		docker start $(SOLR_CONTAINER_NAME); \
	else \
		echo "Solr container '$(SOLR_CONTAINER_NAME)' is already running."; \
	fi
	@echo "Waiting for Solr server to start..."
	@until docker exec $(SOLR_CONTAINER_NAME) solr status > /dev/null 2>&1; do \
		sleep 2; \
	done
	@echo "Solr server is ready!"

create-collections:
	@echo "Checking collection '$(COLLECTION_SIMPLE)'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -q "$(COLLECTION_SIMPLE)"; then \
		echo "Collection '$(COLLECTION_SIMPLE)' already exists."; \
	else \
		echo "Creating collection '$(COLLECTION_SIMPLE)'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c $(COLLECTION_SIMPLE); \
	fi
	@echo "Checking collection '$(COLLECTION_ADVANCED)'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -q "$(COLLECTION_ADVANCED)"; then \
		echo "Collection '$(COLLECTION_ADVANCED)' already exists."; \
	else \
		echo "Creating collection '$(COLLECTION_ADVANCED)'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c $(COLLECTION_ADVANCED); \
	fi

configure-schemas:
	@echo "Applying schema from $(SCHEMA_SIMPLE) to $(COLLECTION_SIMPLE)..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_SIMPLE)" \
		"http://localhost:$(SOLR_PORT)/solr/$(COLLECTION_SIMPLE)/schema"
	@echo "\nApplying schema from $(SCHEMA_ADVANCED) to $(COLLECTION_ADVANCED)..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_ADVANCED)" \
		"http://localhost:$(SOLR_PORT)/solr/$(COLLECTION_ADVANCED)/schema"
	@echo "\nAll schemas configured successfully!"

populate-collections:
	@echo "Copying $(JSON_FILE) to container..."
	docker cp $(JSON_FILE) $(SOLR_CONTAINER_NAME):/tmp/$(JSON_FILE)
	@echo "Populating collection '$(COLLECTION_SIMPLE)'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/$(COLLECTION_SIMPLE)/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/$(JSON_FILE)
	@echo "Populating collection '$(COLLECTION_ADVANCED)'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/$(COLLECTION_ADVANCED)/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/$(JSON_FILE)
	@echo "Both collections populated successfully!"

build-thesaurus: install
	@mkdir -p runs
	@bash -o pipefail -c '$(PYTHON) -m query_reformulation.build_thesaurus | tee runs/thesaurus_log.txt'


clean-solr:
	@echo "Removing container '$(SOLR_CONTAINER_NAME)'..."
	-docker rm -f $(SOLR_CONTAINER_NAME)

# Approach 1: dense retrieval cores (embeddings are generated on the host and loaded into Solr).
.PHONY: semantic-setup

semantic-setup:
	$(PYTHON) semantic/get_embeddings.py < $(JSON_FILE) > semantic/cves_semantic.json
	$(PYTHON) semantic/get_embeddings_multi.py < $(JSON_FILE) > semantic/cves_semantic_multi.json
	@for core in semantic semantic_multi; do \
		docker exec $(SOLR_CONTAINER_NAME) solr create -c cves_$$core; \
		curl -sf -X POST -H 'Content-type:application/json' --data-binary @semantic/$${core}_schema.json \
			http://localhost:$(SOLR_PORT)/solr/cves_$$core/schema; \
		curl -sf -X POST -H 'Content-type:application/json' --data-binary @semantic/cves_$$core.json \
			"http://localhost:$(SOLR_PORT)/solr/cves_$$core/update?commit=true"; \
	done


# ---------------------------------------------------------------------------
# M3: one target per IR method. Run in this order:
#   make solr-setup          Solr container + cves_advanced (lexical base used by the others)
#   make doc-expansion       cves_expanded_q20 + the 4 queries
#   make query-reformulation the 4 rewritten queries on cves_advanced
#   make hybrid              embeddings + cves_semantic + the 4 queries (BM25 + kNN fusion)
#   make llm-reranking       LLM re-ranking of the hybrid results (final system)
#   make evaluate            metrics table + precision-recall curves
# Every target can be re-run. The LLM steps use cached answers, so no API key is needed.
# ---------------------------------------------------------------------------
SOLR_URL = http://localhost:$(SOLR_PORT)/solr
SEMANTIC_JSON = semantic/cves_semantic.json
THESAURUS = query_reformulation/cwe_thesaurus.json

# $(call fresh-core,name): delete the collection if it exists and create it empty,
# so its schema is always applied before any document is added.
define fresh-core
	@if curl -s "$(SOLR_URL)/admin/collections?action=LIST" | grep -q '"$(1)"'; then \
		echo "Deleting old collection '$(1)'..."; \
		curl -s -o /dev/null "$(SOLR_URL)/admin/collections?action=DELETE&name=$(1)"; \
	fi
	@echo "Creating collection '$(1)'..."
	@docker exec $(SOLR_CONTAINER_NAME) solr create -c $(1) > /dev/null 2>&1
endef

# $(call schema,name,file): apply a schema file; stop if Solr rejects it.
define schema
	@echo "Configuring schema of '$(1)' from $(2)..."
	@curl -s -X POST -H 'Content-type:application/json' --data-binary @$(2) \
		"$(SOLR_URL)/$(1)/schema" | grep -q '"status":0' || { echo "Schema rejected for '$(1)'"; exit 1; }
endef

.PHONY: solr-setup doc-expansion query-reformulation hybrid llm-reranking evaluate

solr-setup: run-container
	$(call fresh-core,$(COLLECTION_ADVANCED))
	$(call schema,$(COLLECTION_ADVANCED),$(SCHEMA_ADVANCED))
	@echo "Populating '$(COLLECTION_ADVANCED)' with $(JSON_FILE)..."
	@docker cp $(JSON_FILE) $(SOLR_CONTAINER_NAME):/tmp/$(JSON_FILE)
	@docker exec $(SOLR_CONTAINER_NAME) curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
		--data-binary @/tmp/$(JSON_FILE) \
		'http://localhost:8983/solr/$(COLLECTION_ADVANCED)/update/json/docs?commit=true'
	@echo "Solr is ready with '$(COLLECTION_ADVANCED)'."

doc-expansion:
	$(call fresh-core,cves_expanded_q20)
	$(call schema,cves_expanded_q20,doc_expansion/schema_expanded.json)
	@echo "Populating 'cves_expanded_q20' with doc_expansion/cves_expanded_q20.json..."
	@docker cp doc_expansion/cves_expanded_q20.json $(SOLR_CONTAINER_NAME):/tmp/cves_expanded_q20.json
	@docker exec $(SOLR_CONTAINER_NAME) curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded_q20.json \
		'http://localhost:8983/solr/cves_expanded_q20/update/json/docs?commit=true'
	@$(PYTHON) run_queries.py expanded_q20

query-reformulation: $(THESAURUS)
	@bash -o pipefail -c '$(PYTHON) -m query_reformulation.query_reformulation --modes $(QR_MODES) | tee runs/qr_log.txt'

# The thesaurus is committed; it is only rebuilt (from MITRE's CWE list) if missing.
$(THESAURUS):
	@$(MAKE) --no-print-directory build-thesaurus

hybrid: $(SEMANTIC_JSON)
	$(call fresh-core,cves_semantic)
	$(call schema,cves_semantic,semantic/semantic_schema.json)
	@echo "Populating 'cves_semantic' with the embeddings..."
	@curl -s -o /dev/null -X POST -H 'Content-type:application/json' \
		--data-binary @$(SEMANTIC_JSON) "$(SOLR_URL)/cves_semantic/update?commit=true"
	@$(PYTHON) run_queries.py hybrid_linear_30

# MiniLM embeddings, computed locally; only generated if the file is missing.
$(SEMANTIC_JSON): $(JSON_FILE)
	@echo "Computing MiniLM embeddings for $(JSON_FILE)..."
	@$(PYTHON) semantic/get_embeddings.py < $(JSON_FILE) > $(SEMANTIC_JSON)

llm-reranking:
	@$(PYTHON) rerank.py --base hybrid_linear_30 --out final_hybrid_rerank

evaluate:
	@$(PYTHON) evaluate.py
