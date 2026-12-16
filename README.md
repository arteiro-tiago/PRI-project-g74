# PRI-project-g74

Projeto de recuperação de informação sobre vulnerabilidades CVE. A pipeline
recolhe dados do NVD e do GitHub Advisory Database (GHAD), prepara os dados e
gera uma coleção final para análise e indexação.

## Requisitos

- Python 3
- `make`
- `git`
- Docker

## Executar a pipeline

Na root do repositório, correr:

```bash
make run
```

O comando cria o ambiente virtual `venv` se necessário, instala as dependências
de `requirements.txt` e executa, por ordem:

1. `nvd_collection.py`: clona e filtra os dados NVD;
2. `nvd_preparation.py`: cria `selected_cves.csv`;
3. `ghad_collection.py`: clona o GitHub Advisory Database;
4. `ghad_preparation.py`: cruza e enriquece o csv no `final_cves.csv`.


## Executar a caracterização

Depois de a pipeline gerar `final_cves.csv`, executar:

```bash
venv/bin/python characterizer.py
```

## Instalar Solr e popular collection

Na root do repositório, correr:

```bash
make solr-setup-m2
```

## Avaliação

Com o Solr a correr, gerar os rankings das duas setups e o pool para avaliação:

```bash
venv/bin/python generate_qrels.py
```

Os rankings ficam em `runs/` e o pool em `qrels_template.csv`. Preencher a coluna
`relevant` com `1` (relevante) ou `0` (não relevante). Correr de novo o script
mantém as avaliações já feitas.

Depois de avaliar todos os documentos:

```bash
venv/bin/python evaluate.py
```

Mostra P@10, AP e MAP por setup e gera `figures/pr_curves.png`.

## Expansão de documentos (Doc2Query)

Todo o código está em `doc_expansion/`. Na indexação, o modelo
`doc2query/msmarco-t5-base-v1` (T5) gera, para cada CVE, as queries com que
provavelmente seria procurado, a partir dos campos `description`, `vendor`,
`product` e `summary` (campos vazios ou `n/a` são ignorados).

O script `doc_expansion/doc2query.py` corre o modelo e escreve
`doc_expansion/cves_expanded.json` (os CVEs de `final_cves.json` com o campo
`expansion`). Parâmetros (no topo do script): amostragem top-k com `TOP_K = 10` e
`TEMPERATURE = 1.0`, como no artigo do Doc2Query, e `NUM_QUERIES = 20` queries
por CVE. CVEs que já têm `expansion` nesse ficheiro não são gerados de novo, por isso
uma execução interrompida continua onde parou e correr de novo não volta a correr o
modelo.

```bash
make -f doc_expansion/Makefile doc-expansion            # gerar + criar e popular a collection
make -f doc_expansion/Makefile doc-expansion-generate   # só gerar cves_expanded.json
make -f doc_expansion/Makefile doc-expansion-solr       # só criar, configurar e popular
make -f doc_expansion/Makefile doc-expansion-clean      # apagar a collection
```

## Outros comandos

Para apenas preparar o ambiente e instalar dependências:

```bash
make setup
make install
```

Para remover o ambiente virtual e ficheiros Python compilados:

```bash
make clean
```

Para remover o container contendo o Solr:

```bash
make clean-solr
```

## Milestone 3

Um alvo por método, a correr por esta ordem (cerca de 30 s no total):

```bash
make solr-setup           # container Solr + collection cves_advanced (base lexical)
make doc-expansion        # collection cves_expanded_q20 + as 4 queries
make query-reformulation  # as 4 queries reescritas (thesaurus CWE e LLM) sobre cves_advanced
make hybrid               # embeddings MiniLM + collection cves_semantic + as 4 queries (BM25 + kNN)
make llm-reranking        # re-ranking por LLM dos resultados do hybrid (sistema final)
make evaluate             # tabela de métricas e curvas precision-recall
```

Cada alvo apaga e volta a criar a sua collection, por isso pode ser corrido várias
vezes. As respostas dos LLMs estão em cache, por isso não é preciso nenhuma chave de API.

Outros scripts (todas as setups, incluindo o pool para avaliação manual):

```bash
venv/bin/python generate_qrels.py     # rankings de todas as setups e pool
venv/bin/python analyzer_ablation.py  # ablação dos analyzers
```

As chaves das APIs ficam num `.env` (fora do repositório). As respostas estão em
cache, por isso reproduzir os runs não faz chamadas novas. Os julgamentos
contraditórios resolvidos na junção dos branches estão em `qrels_conflicts.md`.
