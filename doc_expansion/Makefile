ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
VENV = $(ROOT)/venv
PYTHON = $(VENV)/bin/python

DIR = $(ROOT)/doc_expansion
SOLR_CONTAINER_NAME = my-solr
SOLR_PORT = 8983
SCHEMA_EXPANDED = $(DIR)/schema_expanded.json

DOC2QUERY = cd $(ROOT) && $(PYTHON) $(DIR)/doc2query.py

.PHONY: doc-expansion-q20 doc-expansion-q10 doc-expansion-q10_short doc-expansion-q5_short \
	doc-expansion-create-collection-q20 doc-expansion-create-collection-q10 doc-expansion-create-collection-q10_short doc-expansion-create-collection-q5_short \
	doc-expansion-configure-schema-q20 doc-expansion-configure-schema-q10 doc-expansion-configure-schema-q10_short doc-expansion-configure-schema-q5_short \
	doc-expansion-populate-q20 doc-expansion-populate-q10 doc-expansion-populate-q10_short doc-expansion-populate-q5_short \
	doc-expansion-solr-q20 doc-expansion-solr-q10 doc-expansion-solr-q10_short doc-expansion-solr-q5_short \
	doc-expansion-clean-q20 doc-expansion-clean-q10 doc-expansion-clean-q10_short doc-expansion-clean-q5_short

doc-expansion-q20:
	@$(DOC2QUERY) --num-queries 20 --max-input-tokens 512 --max-query-tokens 32 --batch-size 8 \
		--output $(DIR)/cves_expanded_q20.json

doc-expansion-q10:
	@$(DOC2QUERY) --num-queries 10 --max-input-tokens 512 --max-query-tokens 32 --batch-size 8 \
		--output $(DIR)/cves_expanded_q10.json

doc-expansion-q10_short:
	@$(DOC2QUERY) --num-queries 10 --max-input-tokens 256 --max-query-tokens 24 --batch-size 8 \
		--output $(DIR)/cves_expanded_q10_short.json

doc-expansion-q5_short:
	@$(DOC2QUERY) --num-queries 5 --max-input-tokens 128 --max-query-tokens 16 --batch-size 8 \
		--output $(DIR)/cves_expanded_q5_short.json

doc-expansion-solr-q20: doc-expansion-create-collection-q20 doc-expansion-configure-schema-q20 doc-expansion-populate-q20

doc-expansion-create-collection-q20:
	@echo "Checking collection 'cves_expanded_q20'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -qw "cves_expanded_q20"; then \
		echo "Collection 'cves_expanded_q20' already exists."; \
	else \
		echo "Creating collection 'cves_expanded_q20'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c cves_expanded_q20; \
	fi

doc-expansion-configure-schema-q20:
	@echo "Applying schema from $(SCHEMA_EXPANDED) to cves_expanded_q20..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_EXPANDED)" \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q20/schema"

doc-expansion-populate-q20:
	@echo "Copying $(DIR)/cves_expanded_q20.json to container..."
	docker cp $(DIR)/cves_expanded_q20.json $(SOLR_CONTAINER_NAME):/tmp/cves_expanded_q20.json
	@echo "Removing old documents from 'cves_expanded_q20'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q20/update?commit=true"
	@echo "Populating collection 'cves_expanded_q20'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/cves_expanded_q20/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded_q20.json
	@echo "Collection 'cves_expanded_q20' populated successfully!"

doc-expansion-clean-q20:
	@echo "Deleting collection 'cves_expanded_q20'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=cves_expanded_q20"
	rm -rf $(DIR)/__pycache__

doc-expansion-solr-q10: doc-expansion-create-collection-q10 doc-expansion-configure-schema-q10 doc-expansion-populate-q10

doc-expansion-create-collection-q10:
	@echo "Checking collection 'cves_expanded_q10'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -qw "cves_expanded_q10"; then \
		echo "Collection 'cves_expanded_q10' already exists."; \
	else \
		echo "Creating collection 'cves_expanded_q10'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c cves_expanded_q10; \
	fi

doc-expansion-configure-schema-q10:
	@echo "Applying schema from $(SCHEMA_EXPANDED) to cves_expanded_q10..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_EXPANDED)" \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q10/schema"

doc-expansion-populate-q10:
	@echo "Copying $(DIR)/cves_expanded_q10.json to container..."
	docker cp $(DIR)/cves_expanded_q10.json $(SOLR_CONTAINER_NAME):/tmp/cves_expanded_q10.json
	@echo "Removing old documents from 'cves_expanded_q10'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q10/update?commit=true"
	@echo "Populating collection 'cves_expanded_q10'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/cves_expanded_q10/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded_q10.json
	@echo "Collection 'cves_expanded_q10' populated successfully!"

doc-expansion-clean-q10:
	@echo "Deleting collection 'cves_expanded_q10'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=cves_expanded_q10"
	rm -rf $(DIR)/__pycache__

doc-expansion-solr-q10_short: doc-expansion-create-collection-q10_short doc-expansion-configure-schema-q10_short doc-expansion-populate-q10_short

doc-expansion-create-collection-q10_short:
	@echo "Checking collection 'cves_expanded_q10_short'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -qw "cves_expanded_q10_short"; then \
		echo "Collection 'cves_expanded_q10_short' already exists."; \
	else \
		echo "Creating collection 'cves_expanded_q10_short'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c cves_expanded_q10_short; \
	fi

doc-expansion-configure-schema-q10_short:
	@echo "Applying schema from $(SCHEMA_EXPANDED) to cves_expanded_q10_short..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_EXPANDED)" \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q10_short/schema"

doc-expansion-populate-q10_short:
	@echo "Copying $(DIR)/cves_expanded_q10_short.json to container..."
	docker cp $(DIR)/cves_expanded_q10_short.json $(SOLR_CONTAINER_NAME):/tmp/cves_expanded_q10_short.json
	@echo "Removing old documents from 'cves_expanded_q10_short'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q10_short/update?commit=true"
	@echo "Populating collection 'cves_expanded_q10_short'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/cves_expanded_q10_short/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded_q10_short.json
	@echo "Collection 'cves_expanded_q10_short' populated successfully!"

doc-expansion-clean-q10_short:
	@echo "Deleting collection 'cves_expanded_q10_short'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=cves_expanded_q10_short"
	rm -rf $(DIR)/__pycache__

doc-expansion-solr-q5_short: doc-expansion-create-collection-q5_short doc-expansion-configure-schema-q5_short doc-expansion-populate-q5_short

doc-expansion-create-collection-q5_short:
	@echo "Checking collection 'cves_expanded_q5_short'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -qw "cves_expanded_q5_short"; then \
		echo "Collection 'cves_expanded_q5_short' already exists."; \
	else \
		echo "Creating collection 'cves_expanded_q5_short'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c cves_expanded_q5_short; \
	fi

doc-expansion-configure-schema-q5_short:
	@echo "Applying schema from $(SCHEMA_EXPANDED) to cves_expanded_q5_short..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_EXPANDED)" \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q5_short/schema"

doc-expansion-populate-q5_short:
	@echo "Copying $(DIR)/cves_expanded_q5_short.json to container..."
	docker cp $(DIR)/cves_expanded_q5_short.json $(SOLR_CONTAINER_NAME):/tmp/cves_expanded_q5_short.json
	@echo "Removing old documents from 'cves_expanded_q5_short'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/cves_expanded_q5_short/update?commit=true"
	@echo "Populating collection 'cves_expanded_q5_short'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/cves_expanded_q5_short/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded_q5_short.json
	@echo "Collection 'cves_expanded_q5_short' populated successfully!"

doc-expansion-clean-q5_short:
	@echo "Deleting collection 'cves_expanded_q5_short'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=cves_expanded_q5_short"
	rm -rf $(DIR)/__pycache__
