import logging
import os
import threading

import frontmatter
from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

from app.core.cache import TtlLruCache, build_policy_cache, prompt_hash
from app.core.config import get_settings
from app.security.embeddings import FastEmbedEmbeddings

logger = logging.getLogger(__name__)

COLLECTION_NAME = "trust_gateway_policies"


class PolicyDatabase:
    def __init__(self, persist_directory: str | None = None):
        settings = get_settings()
        self.embeddings = FastEmbedEmbeddings(model_name="BAAI/bge-small-en-v1.5")
        self.persist_directory = persist_directory or settings.chroma_persist_directory
        self.policy_directory = settings.policy_directory
        self.vector_store = None
        self.score_threshold = settings.policy_score_threshold
        self.policy_version = 1
        self.policy_count = 0
        self._lock = threading.RLock()
        self._retrieval_cache: TtlLruCache = build_policy_cache()
        self._initialize_db()

    def _initialize_db(self):
        if os.path.exists(self.persist_directory) and os.listdir(self.persist_directory):
            self.vector_store = Chroma(
                persist_directory=self.persist_directory,
                embedding_function=self.embeddings,
                collection_name=COLLECTION_NAME,
                collection_metadata={"hnsw:space": "cosine"},
            )
            self.policy_count = self._count_policy_files()
        else:
            self._build_initial_db()

    def _count_policy_files(self) -> int:
        if not os.path.exists(self.policy_directory):
            return 0
        return sum(
            1
            for filename in os.listdir(self.policy_directory)
            if filename.endswith(".md")
        )

    def _load_policy_documents(self) -> tuple[list[Document], int]:
        policies_dir = self.policy_directory
        documents: list[Document] = []

        if not os.path.exists(policies_dir):
            raise RuntimeError(f"Policy directory not found: {policies_dir}")

        text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=300,
            chunk_overlap=0,
            separators=["\n\n", "\n### ", "\n- ", "\n* "],
        )

        policy_count = 0
        for filename in os.listdir(policies_dir):
            if filename.endswith(".md"):
                policy_count += 1
                filepath = os.path.join(policies_dir, filename)

                with open(filepath, "r", encoding="utf-8") as handle:
                    post = frontmatter.load(handle)
                    parent_metadata = {
                        "policy_id": post.get("policy_id", "UNKNOWN"),
                        "category": post.get("category", "GENERAL"),
                        "severity": post.get("severity", "MEDIUM"),
                        "action": post.get("action", "BLOCK"),
                    }
                    chunks = text_splitter.split_text(post.content.strip())
                    for chunk in chunks:
                        if not chunk.strip():
                            continue
                        documents.append(
                            Document(
                                page_content=chunk.strip(),
                                metadata=parent_metadata.copy(),
                            )
                        )

        if not documents:
            raise RuntimeError(f"No policy files found in {policies_dir}")

        return documents, policy_count

    def _build_initial_db(self):
        documents, policy_count = self._load_policy_documents()
        self.vector_store = Chroma.from_documents(
            documents=documents,
            embedding=self.embeddings,
            persist_directory=self.persist_directory,
            collection_name=COLLECTION_NAME,
            collection_metadata={"hnsw:space": "cosine"},
        )
        self.policy_count = policy_count

    def _drop_collection(self) -> None:
        if self.vector_store is None:
            return
        try:
            self.vector_store.delete_collection()
        except Exception:
            client = getattr(self.vector_store, "_client", None)
            if client is not None:
                try:
                    client.delete_collection(COLLECTION_NAME)
                except Exception:
                    logger.warning("Failed to delete existing policy collection")
        self.vector_store = None

    def retrieve_relevant_policies(self, query: str, category: str, k: int = 2):
        cache_key = ("retrieve", prompt_hash(query), category, k, self.policy_version)
        cached = self._retrieval_cache.get(cache_key)
        if cached is not None:
            return list(cached)

        with self._lock:
            results_with_scores = (
                self.vector_store.similarity_search_with_relevance_scores(
                    query=query,
                    k=k,
                    filter={"category": category} if category else None,
                )
            )

            logger.debug(
                "Policy retrieval query=%r category=%r threshold=%s hits=%s",
                query,
                category,
                self.score_threshold,
                [
                    (doc.metadata.get("policy_id"), round(score, 4))
                    for doc, score in results_with_scores
                ],
            )

            filtered_docs = [
                doc
                for doc, score in results_with_scores
                if score >= self.score_threshold
            ]

            if not filtered_docs and results_with_scores and category != "BENIGN":
                filtered_docs = [results_with_scores[0][0]]

        self._retrieval_cache.set(cache_key, list(filtered_docs))
        return filtered_docs

    def get_policies_by_category(self, category: str):
        """Fallback to retrieve category policies without threshold filtering."""
        cache_key = ("category", category, self.policy_version)
        cached = self._retrieval_cache.get(cache_key)
        if cached is not None:
            return list(cached)

        with self._lock:
            results = self.vector_store.get(where={"category": category})
            docs = []
            if results and results["documents"]:
                for text, meta in zip(results["documents"], results["metadatas"]):
                    docs.append(Document(page_content=text, metadata=meta))

        self._retrieval_cache.set(cache_key, list(docs))
        return docs

    def reload(self) -> dict[str, int]:
        """Re-read Markdown policies, rebuild ChromaDB, and bump the policy version."""
        with self._lock:
            self._drop_collection()
            self._build_initial_db()
            self.policy_version += 1
            self._retrieval_cache.clear()
            logger.info(
                "Reloaded %s policies at version %s",
                self.policy_count,
                self.policy_version,
            )
            return {
                "policy_count": self.policy_count,
                "version": self.policy_version,
            }

    def check_ready(self) -> None:
        """Raise if the Chroma client or policy collection is unavailable."""
        if self.vector_store is None:
            raise RuntimeError("policy vector store is not initialized")

        client = getattr(self.vector_store, "_client", None)
        if client is None:
            raise RuntimeError("chroma client is unavailable")

        client.heartbeat()
        collection_names = {
            collection.name if hasattr(collection, "name") else str(collection)
            for collection in client.list_collections()
        }
        if COLLECTION_NAME not in collection_names:
            raise RuntimeError(f"policy collection '{COLLECTION_NAME}' is missing")


_policy_db: PolicyDatabase | None = None
_uninitialized_policy_version = 1


def get_policy_db() -> PolicyDatabase:
    """Lazily construct the process-wide policy database."""
    global _policy_db
    if _policy_db is None:
        _policy_db = PolicyDatabase()
    return _policy_db


def get_policy_version() -> int:
    """Return the active policy version without forcing Chroma initialization."""
    if _policy_db is not None:
        return _policy_db.policy_version
    return _uninitialized_policy_version


def reset_policy_db() -> None:
    """Clear the cached policy database. Used by tests."""
    global _policy_db, _uninitialized_policy_version
    _policy_db = None
    _uninitialized_policy_version = 1
