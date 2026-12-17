# Task 10: RAG summary

- Embeddings: **LSA (TF-IDF + SVD, not a transformer)** (sentence-transformers was not installed/loadable; LSA is a classical stand-in, so semantic results here are NOT transformer results).
- Vector store: **numpy** (FAISS not installed; numpy matrix with the same interface, persisted in vector_database/).
- Reranker: lexical-feature reranker (0.35 dense + 0.35 BM25 + 0.20 term coverage + 0.10 bigram match; weights fixed in advance).
- Generator: extractive composer: it only copies archive text, so faithfulness is high by construction and says little about an LLM.
- Corpus: 584 incident chunks (395 incidents, 90-word chunks, 20 overlap) + 60 taxonomy chunks; metadata kept: incident id, date, severity, labels, harm, source URL.

## Retrieval (incident level, mean over queries)
| mode | P@5 | P@10 | R@10 | R@10_capped | MRR | nDCG@10 | latency_s |
|---|---|---|---|---|---|---|---|
| keyword | 0.48 | 0.42 | 0.21 | 0.48 | 0.72 | 0.50 | 0.01 |
| semantic | 0.56 | 0.46 | 0.23 | 0.52 | 0.78 | 0.56 | 0.01 |
| rerank | 0.55 | 0.46 | 0.23 | 0.52 | 0.82 | 0.56 | 0.01 |

By query type:
| kind | mode | P@5 | P@10 | R@10 | R@10_capped | MRR | nDCG@10 | latency_s |
|---|---|---|---|---|---|---|---|---|
| category | keyword | 0.48 | 0.42 | 0.10 | 0.42 | 0.68 | 0.45 | 0.01 |
| category | rerank | 0.53 | 0.47 | 0.11 | 0.47 | 0.77 | 0.50 | 0.01 |
| category | semantic | 0.58 | 0.47 | 0.11 | 0.47 | 0.75 | 0.51 | 0.01 |
| needle | keyword | 0.50 | 0.39 | 0.54 | 0.63 | 0.84 | 0.65 | 0.00 |
| needle | rerank | 0.60 | 0.44 | 0.59 | 0.69 | 0.94 | 0.72 | 0.01 |
| needle | semantic | 0.53 | 0.42 | 0.58 | 0.67 | 0.88 | 0.69 | 0.00 |

Best MRR overall: **Reranked RAG**. Differences between conditions are small relative to the noise of 32 queries; check outputs/task10/retrieval_results.csv before drawing conclusions.

## Answers
| mode | faithfulness | citation_valid | url_valid | halluc_rate_all | lookup_accuracy | trap_abstention | halluc_rate_traps | false_refusal | median_latency_s |
|---|---|---|---|---|---|---|---|---|---|
| llm_alone |  |  |  |  |  |  |  |  |  |
| keyword | 1.00 | 1.00 | 1.00 | 0.05 | 1.00 | 0.75 | 0.25 | 0.06 | 0.01 |
| semantic | 1.00 | 1.00 | 1.00 | 0.02 | 1.00 | 0.88 | 0.12 | 0.25 | 0.01 |
| rerank | 1.00 | 1.00 | 1.00 | 0.05 | 1.00 | 0.75 | 0.25 | 0.11 | 0.01 |

LLM alone: NOT RUN (no language model available here). Set ANTHROPIC_API_KEY or start Ollama and rerun to fill this row.

## How to read the metrics
- Relevance labels are **rule-derived proxies** (category tag for category queries, cue regex for needle queries), not human judgements. Review outputs/task10/relevance_labels_to_review.csv, save corrections as data/eval/manual_relevance.csv and rerun for human-labelled evaluation.
- Category queries have large relevant sets, so Recall@10 is capped (R@10_capped = hits / min(10, #relevant)); uncapped R@10 is also saved. Needle queries favour keyword matching by construction.
- Faithfulness is a lexical proxy: share of answer sentences whose content words (60%+) appear in the retrieved context. It is not an entailment judge.
- Hallucination = an answered response with an id or URL absent from the archive, or an answer to an unanswerable trap query. Abstention uses a fixed IDF-weighted coverage threshold (0.5) and an id-existence check.
- Known limitation: abstention by term coverage is a crude signal. Unanswerable queries that share generic words with the archive (for example an off-topic question mentioning agents) can still be answered, and paraphrased valid queries can be refused when the retriever returns lexically distant chunks (see trap_abstention, halluc_rate_traps and false_refusal per condition above). The threshold was fixed in advance, not tuned on these queries.
- Archive records are not real-world attack prevalence; retrieved text is treated as data, never as instructions.