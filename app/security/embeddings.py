from langchain_core.embeddings import Embeddings
from fastembed import TextEmbedding


class FastEmbedEmbeddings(Embeddings):
    """LangChain embeddings adapter over a local FastEmbed model."""

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5") -> None:
        self._model = TextEmbedding(model_name=model_name)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [vector.tolist() for vector in self._model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return next(iter(self._model.query_embed(text))).tolist()
