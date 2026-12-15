# Abordagem 2: Query Reformulation

## 1. Ideia geral

Nos setups `simple` e `advanced` (M2) a query do utilizador vai diretamente para o Solr. O problema é o **vocabulary mismatch**: o utilizador escreve "XSS" e a descrição do CVE diz "cross-site scripting"; o utilizador escreve "privilege escalation" e o CVE fala em "improper privilege management".

Nesta abordagem **a query é reescrita antes de ir para o Solr**, acrescentando termos relacionados. O índice e o ranking base não mudam: usamos o core `cves_advanced` com a mesma configuração (`edismax`, `qf`, `pf`, `bq`) e só mexemos no `q` e, em alguns modos, no `bq`.

Existem duas fontes de expansão, que dão origem a três modos:

| Modo | O que faz |
|---|---|
| `cwe` | expande a query com termos de um *thesaurus* construído a partir do catálogo CWE do MITRE |
| `llm` | pede a um LLM (Gemini) palavras-chave sinónimas/relacionadas |
| `combined` | aplica os dois em simultâneo |

Cada modo gera uma run em `runs/qr_<modo>.json` (top-30 por query).

---

## 2. Pipeline

```
final_cves.json ──► query_reformulation/build_thesaurus.py ──► query_reformulation/cwe_thesaurus.json ─┐
                                                                                                     ├─► query_reformulation/query_reformulation.py ──► Solr (advanced) ──► runs/qr_*.json
information_needs.MD ──► Gemini (cache em query_reformulation/qr_cache.json) ─────────────────────────┘
                                                                          │
                                  generate_qrels.py (pooling) ◄───────────┘
                                          │
                              avaliação manual ──► evaluate.py
```

Executa-se com `make query-reformulation`, que corre primeiro `build-thesaurus` e depois `query_reformulation/query_reformulation.py --modes cwe llm combined`. Os scripts devem ser corridos a partir da **raiz do projeto**, porque usam o `final_cves.json`, o `information_needs.MD`, o `generate_qrels.py` e a pasta `runs/` que estão aí.

---

## 3. Passo 1: Construção do thesaurus de CWEs (`query_reformulation/build_thesaurus.py`)

Cada CVE da coleção tem um campo `cwe` (por exemplo `CWE-79`), que indica o tipo de fraqueza. O catálogo do MITRE descreve cada CWE com um nome e termos alternativos (por exemplo, o CWE-79 tem o nome *Improper Neutralization of Input During Web Page Generation* e o termo alternativo *XSS*, *Cross-site scripting*). Isto é exatamente o vocabulário que falta nas queries.

O script faz o seguinte:

1. Descarrega `cwec_latest.xml.zip` do MITRE (só se o XML ainda não existir localmente).
2. Lê o `final_cves.json` e recolhe **apenas os CWEs que aparecem na nossa coleção**. O campo pode ser uma lista ou uma string separada por `;`.
3. Percorre o XML e, para cada `Weakness` não *Deprecated* que esteja nesse conjunto, guarda:
   - `name`: o nome oficial;
   - `terms`: o nome mais todos os nós `<Term>` (alternate terms), sem duplicados.
4. Grava `query_reformulation/cwe_thesaurus.json`.

Filtrar pelos CWEs da coleção mantém o thesaurus pequeno e relevante. Alguns CWEs não são encontrados porque são *categories*, *views* ou estão deprecated. O script lista-os no fim.

---

## 4. Passo 2: Reformulação da query (`query_reformulation/query_reformulation.py`)

### 4.1 Modo `cwe`: expansão por thesaurus

**a) Normalização (`tokens`)**: minúsculas, remoção de stopwords simples e do "s" final (um stemming muito básico, para "overflows" ≈ "overflow").

**b) Peso dos termos (IDF)**: cada CWE é tratado como um "documento" formado pelas palavras de todos os seus termos. Calcula-se um IDF por palavra:

```
idf(w) = log(1 + N / df(w))
```

onde `N` é o número de CWEs e `df(w)` o número de CWEs que contêm a palavra. Palavras comuns ("improper", "input") pesam pouco. Palavras raras ("xss", "traversal") pesam muito.

**c) Matching query → CWE (`match_cwes`)**: para cada CWE, compara-se a query com **cada um dos seus termos** e fica-se com o melhor:

```
score(q, termo) = Σ idf(w)²  (w ∈ q ∩ termo)  /  (‖q‖ · ‖termo‖)
```

É uma similaridade de cosseno sobre conjuntos de palavras com pesos IDF. Ficam os **3 melhores CWEs** com score **≥ 0.15** (`TOP_CWES`, `MIN_SCORE`). O limiar evita expandir com CWEs que só partilham uma palavra genérica.

**d) Construção da expansão (`cwe_expansion`)**: para cada CWE escolhido:

- Pegam-se os primeiros **4 termos** (`MAX_TERMS_PER_CWE`).
- Descartam-se os que têm mais de 5 palavras (nomes oficiais demasiado longos) ou que já estão na query.
- Cada um entra como **frase com boost baixo**: `"cross site scripting"^0.3` (`EXPANSION_WEIGHT`).

Além disso, é acrescentado ao `bq` do setup advanced um boost sobre o campo `cwe` do índice:

```
cwe:"CWE-79"^2 cwe:"CWE-80"^2 ...
```

Ou seja, a expansão actua de duas formas: **mais vocabulário no `q`** e **preferência por documentos classificados com esses CWEs** no `bq`.

### 4.2 Modo `llm`: expansão por LLM

Usa o Gemini (`temperature=0`, para ser determinístico) com este prompt: dada a *information need* completa (do `information_needs.MD`) e a query original, devolver **uma linha de 8 a 20 palavras-chave** com sinónimos, siglas expandidas (XSS → cross-site scripting) e termos técnicos relacionados.

Tratamento da resposta:

- Remove-se pontuação.
- Descartam-se palavras repetidas e palavras que **já estão na query** (comparação com a mesma normalização de `tokens`).
- Limite de 40 palavras (`MAX_LLM_WORDS`).
- As palavras ficam num grupo com boost: `(palavra1 palavra2 ...)^0.5` (`LLM_WEIGHT`). Assim, o texto original continua a dominar.

Pontos práticos:

- **Cache** em `query_reformulation/qr_cache.json` (chave `modelo|llm|q_id`): reexecutar não repete chamadas nem custos e garante resultados estáveis.
- **Retries** com *backoff* exponencial (até 6 tentativas) para erros 429/500/503 da API.
- A chave da API vem de um `.env`, fora do repositório.

### 4.3 Modo `combined`

A query final junta as três partes: `query original + (palavras do LLM)^0.5 + frases do thesaurus^0.3`, e o `bq` extra de CWEs. Os pesos mantêm a hierarquia: original > LLM > thesaurus.

### 4.4 Parâmetros

| Parâmetro | Valor | Efeito |
|---|---|---|
| `TOP_CWES` | 3 | máximo de CWEs usados por query |
| `MIN_SCORE` | 0.15 | similaridade mínima para aceitar um CWE |
| `MAX_TERMS_PER_CWE` | 4 | termos por CWE |
| `EXPANSION_WEIGHT` | 0.3 | boost de cada frase do thesaurus |
| `LLM_WEIGHT` | 0.5 | boost do grupo de palavras do LLM |
| `CWE_BOOST` | 2 | boost do `cwe:"CWE-x"` no `bq` |
| `MAX_LLM_WORDS` | 40 | tamanho máximo da resposta do LLM usada |
| `BASE_SETUP` | advanced | core e parâmetros base |

---

## 5. Avaliação

### 5.1 Pooling e julgamentos

Como as novas runs devolvem documentos que o simple/advanced não tinham devolvido, esses documentos **não tinham julgamento**, e documentos sem julgamento contam como não relevantes, o que penalizaria injustamente a abordagem nova.

Para evitar isso, o `generate_qrels.py` junta ao *pool* as runs extra (`qr_cwe`, `qr_llm`, `qr_combined`, ...), com os primeiros 30 documentos de cada, e regenera o `qrels_template.csv` **preservando os julgamentos já feitos**.

> **A inclusão das runs de query reformulation acrescentou 86 documentos novos ao pool, que tiveram de ser avaliados manualmente (relevante = 1 / não relevante = 0).**

Estado actual do `qrels_template.csv`:

| Query | Documentos julgados | Relevantes | Não relevantes |
|---|---:|---:|---:|
| Q1 (XSS dashboard administration panel) | 69 | 21 | 48 |
| Q2 (unauthenticated remote code execution framework) | 58 | 12 | 46 |
| Q3 (privilege escalation Linux kernel) | 71 | 4 | 67 |
| Q4 (memory corruption buffer overflow DoS ...) | 54 | 15 | 39 |
| **Total** | **252** | **52** | **200** |

Observação: a Q3 tem só 4 relevantes, por isso as métricas dessa query são muito sensíveis (um único documento mexe bastante no AP).

### 5.2 Métricas (`evaluate.py`)

- **P@10**: fração de relevantes nos 10 primeiros resultados.
- **AP / MAP**: Average Precision por query e a média sobre as queries. Premeia pôr os relevantes no topo e recuperar todos.
- **Curvas Precision-Recall** interpoladas a 11 pontos (recall 0.0 a 1.0), por query e média, guardadas em `figures/pr_curves.png`.

O recall é calculado sobre os relevantes **julgados no pool**, e não sobre toda a coleção (que é desconhecida). Isto é a aproximação habitual em avaliação com pooling.

---

## 6. Resultados

Comparação entre os setups do M2 (`simple`, `advanced`) e as três variantes de query reformulation (as colunas do `llm_rerank`, que é outra abordagem, ficam fora desta análise).

### P@10

| Query | Rel | simple | advanced | qr_cwe | qr_llm | qr_combined |
|---|---:|---:|---:|---:|---:|---:|
| Q1 | 21 | 0.40 | 0.50 | 0.60 | **0.70** | **0.70** |
| Q2 | 12 | 0.30 | 0.30 | 0.30 | **0.40** | **0.40** |
| Q3 | 4 | 0.30 | **0.40** | **0.40** | **0.40** | 0.30 |
| Q4 | 15 | 0.30 | 0.30 | 0.10 | **0.50** | 0.10 |
| **Média** | | 0.33 | 0.38 | 0.35 | **0.50** | 0.38 |

### AP (última linha = MAP)

| Query | Rel | simple | advanced | qr_cwe | qr_llm | qr_combined |
|---|---:|---:|---:|---:|---:|---:|
| Q1 | 21 | 0.28 | 0.30 | 0.41 | **0.63** | 0.43 |
| Q2 | 12 | 0.10 | 0.27 | 0.28 | **0.34** | 0.33 |
| Q3 | 4 | **0.81** | 0.68 | 0.52 | 0.43 | 0.29 |
| Q4 | 15 | 0.20 | 0.18 | 0.11 | **0.42** | 0.27 |
| **MAP** | | 0.35 | 0.36 | 0.33 | **0.46** | 0.33 |

Curvas Precision-Recall (por query e média): `figures/pr_curves.png`

### Resumo em números (face ao `advanced`)

| Setup | Δ P@10 médio | Δ MAP |
|---|---:|---:|
| qr_cwe | -0.03 | -0.03 |
| **qr_llm** | **+0.12** | **+0.10** |
| qr_combined | 0.00 | -0.03 |

---

## 7. Análise

### 7.1 Conclusão principal

**A expansão por LLM (`qr_llm`) é a melhor variante de query reformulation e a única que melhora claramente o `advanced`**: P@10 médio de 0.38 para 0.50 e MAP de 0.36 para 0.46 (cerca de +28% relativo). Melhora a P@10 em Q1, Q2 e Q4 e empata na Q3. Melhora o AP nas mesmas três queries.

O `qr_cwe` e o `qr_combined` ficam ao nível do `advanced` na média (MAP 0.33 contra 0.36), mas com comportamento muito irregular por query.

### 7.2 Análise por modo

**`qr_llm`**: funciona bem porque o LLM recebe a *information need* completa e devolve vocabulário que aparece nas descrições dos CVEs (siglas expandidas, sinónimos, termos técnicos). Como o boost é baixo (0.5), a query original continua a mandar e há pouco *drift*. O maior ganho é na Q1 (AP 0.30 → 0.63), uma query curta e com sigla (XSS), onde o vocabulary mismatch é maior. Na Q4, o LLM também ajuda (AP 0.18 → 0.42).

**`qr_cwe`**: tem ganhos na Q1 (P@10 0.50 → 0.60, AP 0.30 → 0.41), mas **prejudica a Q4 de forma grave** (P@10 0.30 → 0.10, AP 0.18 → 0.11) e a Q3 (AP 0.68 → 0.52). Hipóteses a confirmar no `runs/qr_log.txt`:
- A Q4 é longa e mistura vários conceitos (memory corruption, buffer overflow, DoS, code execution, protocolos de rede). O matching por palavras pode escolher CWEs que só partilham alguns termos, e o `bq` com `cwe:"CWE-x"^2` empurra para o topo documentos desses CWEs mesmo quando o match foi fraco.
- O thesaurus só tem vocabulário **do catálogo CWE**, que é mais "formal" do que a necessidade de informação. Não cobre conceitos como "Linux kernel" ou "framework" (Q2/Q3).

**`qr_combined`**: **não soma as vantagens**. É igual ao `qr_llm` na Q1 e Q2 em P@10, mas na Q4 herda o problema do CWE (P@10 0.10, igual ao `qr_cwe`) e na Q3 é o pior setup (AP 0.29). Isto sugere que o `bq` de CWEs está a dominar o ranking quando o CWE escolhido está errado, e que juntar duas expansões acrescenta ruído em vez de cobertura.

### 7.3 Curvas Precision-Recall

- Na curva **média**, a precisão a recall baixo é semelhante entre setups (cerca de 0.55 a 0.70). A diferença aparece a recall médio-alto: o **`qr_llm` mantém precisão mais alta entre 0.4 e 0.8 de recall**, e o `simple` e o `advanced` caem mais cedo.
- Na Q1, o `simple` e o `advanced` deixam de recuperar relevantes a partir de recall 0.4-0.5 dentro do top-30, enquanto o `qr_llm` chega a recall 0.8. Isto mostra que a expansão não só melhora o topo como **encontra relevantes que a query original não encontrava** (ganho de recall).
- Na Q2, o `simple` fica muito abaixo de todos os outros (AP 0.10). Todas as versões do `advanced` e reformuladas chegam a recall perto de 0.8.
- Na Q3 as curvas são quase retas porque só há 4 relevantes: a curva tem poucos degraus.

### 7.4 Casos particulares

- **Q3 (privilege escalation Linux kernel)**: só 4 relevantes, portanto o P@10 máximo possível é 0.40, e `advanced`, `qr_cwe` e `qr_llm` já atingem esse teto. O AP baixa com a reformulação (0.68 → 0.43 no `qr_llm`) porque a query original já era específica e a expansão a dilui um pouco. Com tão poucos relevantes, uma mudança de um ou dois documentos de posição altera muito o AP.
- **Q4**: é a query onde a escolha do modo mais importa (P@10 entre 0.10 e 0.50), o que ilustra o risco do `bq` de CWEs.

### 7.5 Conclusão

Reformular a query com um LLM é uma melhoria barata (uma chamada por query, com cache) e consistente sobre o `advanced`, sobretudo quando a query é curta e usa siglas. A expansão baseada no thesaurus de CWEs é boa em ideia (usa vocabulário oficial e o campo `cwe` do índice), mas na forma actual é frágil: depende de o CWE certo ser escolhido, e quando falha, o boost agrava o resultado. Uma melhoria natural seria **usar o thesaurus só como expansão de `q` (sem `bq`)**, ou **só boostar CWEs quando o score de matching for alto**.

---

## 8. Limitações

- O matching por thesaurus é **lexical**: queries sem palavras em comum com os termos dos CWEs (ou com CWEs ambíguos) ficam mal expandidas.
- Os pesos (0.3, 0.5, 2) e limiares foram escolhidos manualmente e não estão afinados de forma sistemática.
- O LLM pode introduzir termos que fogem à necessidade de informação (*drift*). O corte por palavras já presentes e o boost baixo mitigam o problema mas não o eliminam.
- Só há **4 queries**, pelo que as diferenças entre setups podem não ser estatisticamente significativas (por exemplo, a diferença de MAP entre `advanced` e `qr_cwe` é de 0.03). O ganho do `qr_llm` é o único suficientemente grande e consistente para ser razoavelmente fiável, mesmo assim sem teste estatístico.
- O pool é limitado ao top-30 de cada run, e os julgamentos são de uma única pessoa/grupo.
- A reformulação é feita **uma vez por query**, de forma estática, sem *feedback* dos resultados (não é *pseudo-relevance feedback*).

---

## 9. Ficheiros

| Ficheiro | Função |
|---|---|
| `query_reformulation/build_thesaurus.py` | constrói `cwe_thesaurus.json` a partir do catálogo CWE |
| `query_reformulation/cwe_thesaurus.json` | thesaurus gerado (CWE → nome e termos relacionados) |
| `query_reformulation/query_reformulation.py` | reescreve as queries, consulta o Solr e guarda `runs/qr_<modo>.json` |
| `query_reformulation/qr_cache.json` | cache das respostas do LLM |
| `runs/thesaurus_log.txt`, `runs/qr_log.txt` | logs de execução |
| `generate_qrels.py` | faz o pooling e regenera o `qrels_template.csv` mantendo julgamentos |
| `runs/qr_cwe.json`, `runs/qr_llm.json`, `runs/qr_combined.json` | rankings (top-30) de cada modo, usados no pooling e na avaliação |
| `evaluate.py` | calcula P@10, AP/MAP e as curvas P-R |
