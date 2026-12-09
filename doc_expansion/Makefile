VENV = venv
PYTHON = $(VENV)/bin/python

DIR = doc_expansion
SOLR_CONTAINER_NAME = my-solr
SOLR_PORT = 8983
COLLECTION_EXPANDED = cves_expanded
SCHEMA_EXPANDED = $(DIR)/schema_expanded.json
JSON_FILE = $(DIR)/cves_expanded.json

.PHONY: doc-expansion doc-expansion-generate doc-expansion-solr doc-expansion-create-collection \
	doc-expansion-configure-schema doc-expansion-populate doc-expansion-clean

doc-expansion: doc-expansion-generate doc-expansion-solr

doc-expansion-generate:
	@$(PYTHON) $(DIR)/doc2query.py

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
	docker cp $(JSON_FILE) $(SOLR_CONTAINER_NAME):/tmp/cves_expanded.json
	@echo "Removing old documents from '$(COLLECTION_EXPANDED)'..."
	curl -X POST -H 'Content-Type: application/json' \
		--data-binary '{"delete":{"query":"*:*"}}' \
		"http://localhost:$(SOLR_PORT)/solr/$(COLLECTION_EXPANDED)/update?commit=true"
	@echo "Populating collection '$(COLLECTION_EXPANDED)'..."
	docker exec $(SOLR_CONTAINER_NAME) curl -X POST \
		'http://localhost:8983/solr/$(COLLECTION_EXPANDED)/update/json/docs?commit=true' \
		-H 'Content-Type: application/json' \
		--data-binary @/tmp/cves_expanded.json
	@echo "Collection '$(COLLECTION_EXPANDED)' populated successfully!"

doc-expansion-clean:
	@echo "Deleting collection '$(COLLECTION_EXPANDED)'..."
	-curl "http://localhost:$(SOLR_PORT)/solr/admin/collections?action=DELETE&name=$(COLLECTION_EXPANDED)"
	rm -rf $(DIR)/__pycache__
