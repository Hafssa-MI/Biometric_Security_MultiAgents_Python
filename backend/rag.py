import os
from pathlib import Path
import chromadb
from chromadb.config import Settings
from sentence_transformers import SentenceTransformer
from typing import List, Dict

CHROMA_PATH = Path("chroma_db")
KNOWLEDGE_BASE_PATH = Path("data/knowledge_base")

embedding_model = SentenceTransformer("all-MiniLM-L6-v2")

chroma_client = chromadb.PersistentClient(
    path=str(CHROMA_PATH),
    settings=Settings(anonymized_telemetry=False)
)

def get_or_create_collection(name: str = "biometric_knowledge"):
    collection = chroma_client.get_or_create_collection(
        name=name,
        metadata={"hnsw:space": "cosine"}
    )
    return collection

def embed_texts(texts: List[str]) -> List[List[float]]:
    embeddings = embedding_model.encode(texts, convert_to_list=True)
    return embeddings

def ingest_document(file_path: Path, collection_name: str = "biometric_knowledge"):
    collection = get_or_create_collection(collection_name)
    
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    chunks = chunk_text(content, chunk_size=500, overlap=50)
    
    if not chunks:
        print(f"[RAG] No chunks extracted from {file_path.name}")
        return

    embeddings = embed_texts(chunks)
    
    ids = [f"{file_path.stem}_{i}" for i in range(len(chunks))]
    metadatas = [{"source": file_path.name, "chunk_index": i} for i in range(len(chunks))]

    existing_ids = set(collection.get()["ids"])
    new_ids, new_chunks, new_embeddings, new_metadatas = [], [], [], []
    for id_, chunk, emb, meta in zip(ids, chunks, embeddings, metadatas):
        if id_ not in existing_ids:
            new_ids.append(id_)
            new_chunks.append(chunk)
            new_embeddings.append(emb)
            new_metadatas.append(meta)

    if new_ids:
        collection.add(
            ids=new_ids,
            documents=new_chunks,
            embeddings=new_embeddings,
            metadatas=new_metadatas
        )
        print(f"[RAG] Ingested {len(new_ids)} chunks from {file_path.name}")
    else:
        print(f"[RAG] {file_path.name} already ingested, skipping.")

def chunk_text(text: str, chunk_size: int = 500, overlap: int = 50) -> List[str]:
    words = text.split()
    chunks = []
    start = 0
    while start < len(words):
        end = start + chunk_size
        chunk = " ".join(words[start:end])
        chunks.append(chunk)
        start += chunk_size - overlap
    return chunks

def ingest_all_knowledge_base():
    if not KNOWLEDGE_BASE_PATH.exists():
        print(f"[RAG] Knowledge base path not found: {KNOWLEDGE_BASE_PATH}")
        return

    txt_files = list(KNOWLEDGE_BASE_PATH.glob("*.txt"))
    if not txt_files:
        print("[RAG] No .txt files found in knowledge base.")
        return

    for file_path in txt_files:
        ingest_document(file_path)

    print("[RAG] All knowledge base documents ingested.")

def query_knowledge_base(query: str, n_results: int = 4, collection_name: str = "biometric_knowledge") -> List[Dict]:
    collection = get_or_create_collection(collection_name)
    
    count = collection.count()
    if count == 0:
        print("[RAG] Collection is empty. Run ingest first.")
        return []

    query_embedding = embed_texts([query])[0]

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=min(n_results, count),
        include=["documents", "metadatas", "distances"]
    )

    output = []
    for i in range(len(results["ids"][0])):
        output.append({
            "id": results["ids"][0][i],
            "document": results["documents"][0][i],
            "metadata": results["metadatas"][0][i],
            "distance": results["distances"][0][i]
        })

    return output

def format_rag_results(results: List[Dict]) -> str:
    if not results:
        return "No relevant knowledge base entries found."
    
    formatted = []
    for i, r in enumerate(results):
        source = r["metadata"].get("source", "unknown")
        formatted.append(f"[Source {i+1}: {source}]\n{r['document']}")
    
    return "\n\n---\n\n".join(formatted)