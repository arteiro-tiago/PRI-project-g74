VENV = venv
PYTHON = $(VENV)/bin/python

DIR = doc_expansion
SOLR_CONTAINER_NAME = my-solr
SOLR_PORT = 8983
SCHEMA_EXPANDED = $(DIR)/schema_expanded.json

# Doc2Query run variants: <variant>_ARGS are passed to doc2query.py.
# The output of each one is $(DIR)/cves_expanded_<variant>.json.
VARIANTS = q20 q10 q10_short q5_short
q20_ARGS       = --num-queries 20 --max-input-tokens 512 --max-query-tokens 32 --batch-size 8
q10_ARGS       = --num-queries 10 --max-input-tokens 512 --max-query-tokens 32 --batch-size 8
q10_short_ARGS = --num-queries 10 --max-input-tokens 256 --max-query-tokens 24 --batch-size 8
q5_short_ARGS  = --num-queries 5  --max-input-tokens 128 --max-query-tokens 16 --batch-size 8

# Variant indexed by the Solr targets: make ... doc-expansion-solr VARIANT=q10
VARIANT ?= q20
COLLECTION_EXPANDED = cves_expanded_$(VARIANT)
JSON_FILE = $(DIR)/cves_expanded_$(VARIANT).json

GENERATE_TARGETS = $(addprefix doc-expansion-generate-,$(VARIANTS))

.PHONY: doc-expansion doc-expansion-generate $(GENERATE_TARGETS) doc-expansion-solr doc-expansion-solr-all \
	doc-expansion-create-collection doc-expansion-configure-schema doc-expansion-populate \
	doc-expansion-clean doc-expansion-clean-all

doc-expansion: doc-expansion-generate doc-expansion-solr-all

# Generate every variant (each run resumes from its own output file).
doc-expansion-generate: $(GENERATE_TARGETS)

$(GENERATE_TARGETS): doc-expansion-generate-%:
	@$(PYTHON) $(DIR)/doc2query.py $($*_ARGS) --output $(DIR)/cves_expanded_$*.json

# Create and populate one collection per variant.
doc-expansion-solr-all:
	@for v in $(VARIANTS); do $(MAKE) --no-print-directory -f $(DIR)/Makefile doc-expansion-solr VARIANT=$$v || exit 1; done

doc-expansion-solr: doc-expansion-create-collection doc-expansion-configure-schema doc-expansion-populate

doc-expansion-create-collection:
	@echo "Checking collection '$(COLLECTION_EXPANDED)'..."
	@if docker exec $(SOLR_CONTAINER_NAME) solr status | grep -q "$(COLLECTION_EXPANDED)"; then \
		echo "Collection '$(COLLECTION_EXPANDED)' already exists."; \
	else \
		echo "Creating collection '$(COLLECTION_EXPANDED)'..."; \
		docker exec -i $(SOLR_CONTAINER_NAME) solr create -c $(COLLECTION_EXPANDED); \
	fi

doc-expansion-configure-schema:
	@echo "Applying schema from $(SCHEMA_EXPANDED) to $(COLLECTION_EXPANDED)..."
	curl -X POST -H 'Content-type:application/json' \
		--data-binary "@$(SCHEMA_EXPANDED)" \
		"http://localhost:$(SOLR_PORT)/solr/$(COLLECTION_EXPANDED)/schema"

doc-expansion-populate:
	@echo "Copying $(JSON_FILE) to container..."
	docker cp $(JSON_FILE) $(SOLR_CONTAINER_NAME):/tmp/$(COLLECTION_EXPANDED).json
	@echo "Removing old documents from '$(COLLECTION_EXPANDED)'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/$(COLLECTION_EXPANDED)/update?commit=true"
	@echo "Populating collection '$(COLLECTION_EXPANDED)'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/$(COLLECTION_EXPANDED)/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/$(COLLECTION_EXPANDED).json
	@echo "Collection '$(COLLECTION_EXPANDED)' populated successfully!"

doc-expansion-clean:
	@echo "Deleting collection '$(COLLECTION_EXPANDED)'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=$(COLLECTION_EXPANDED)"
	rm -rf $(DIR)/__pycache__

doc-expansion-clean-all:
	@for v in $(VARIANTS); do $(MAKE) --no-print-directory -f $(DIR)/Makefile doc-expansion-clean VARIANT=$$v; done
