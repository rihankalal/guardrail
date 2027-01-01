import json
import os

from langchain_text_splitters import RecursiveCharacterTextSplitter
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PayloadSchemaType, PointStruct, VectorParams
from sentence_transformers import SentenceTransformer

from config import COLLECTION, EMBEDDING_MODEL, QDRANT_API_KEY, QDRANT_URL
from database import init_db, log_document_alert
from guardrails import screen_injection
from users import LEVELS

DOCS_FOLDER = "docs"


def load_documents():
    """Yields (filename, text, classification) for every document."""
    with open("classifications.json", encoding="utf-8") as f:
        classifications = json.load(f)

    for filename in sorted(os.listdir(DOCS_FOLDER)):
        if not filename.endswith(".txt"):
            continue
        classification = classifications.get(filename)
        if classification is None:
            # Fail closed: a forgotten label must not expose a document
            print(f"WARNING: {filename} has no classification, treating it as Restricted")
            classification = "Restricted"
        if classification not in LEVELS:
            raise ValueError(f"{filename}: unknown classification '{classification}'")
        with open(os.path.join(DOCS_FOLDER, filename), encoding="utf-8") as f:
            yield filename, f.read().strip(), classification


def build_points(model):
    # Small chunks make matching precise. The full document is stored next to each
    # chunk so the LLM never sees a heading without the figures below it.
    splitter = RecursiveCharacterTextSplitter(chunk_size=300, chunk_overlap=50)
    points = []
    for filename, text, classification in load_documents():
        screen = screen_injection(text)
        if screen.blocked:
            print(f"WARNING: {filename} contains instruction-like text, please review it")
            log_document_alert(
                source=filename, classification=classification, found_during="ingest", **screen.log_fields()
            )
        title = os.path.splitext(filename)[0].replace("_", " ").title()
        chunks = splitter.split_text(text)
        print(f"{filename} ({classification}): {len(chunks)} chunks")
        for chunk in chunks:
            points.append(
                PointStruct(
                    id=len(points),
                    vector=model.encode(f"{title}\n{chunk}").tolist(),
                    payload={
                        "source": filename,
                        "classification": classification,
                        "document": text,
                    },
                )
            )
    return points


def ingest(client, model):
    points = build_points(model)
    # Rebuild from scratch, so a document that was reclassified or removed
    # cannot stay searchable under its old label
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        COLLECTION,
        vectors_config=VectorParams(size=len(points[0].vector), distance=Distance.COSINE),
    )
    for field in ("classification", "source"):
        client.create_payload_index(COLLECTION, field, PayloadSchemaType.KEYWORD)
    client.upsert(COLLECTION, points=points)
    return len(points)


if __name__ == "__main__":
    init_db()
    total = ingest(
        QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY),
        SentenceTransformer(EMBEDDING_MODEL),
    )
    print(f"\nUploaded {total} chunks to Qdrant.")
