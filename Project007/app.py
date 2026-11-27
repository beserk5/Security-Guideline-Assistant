import numpy as np
import ollama
import streamlit as st
from sentence_transformers import SentenceTransformer

LLM = "llama3.2:1b"
TOP_K = 3


@st.cache_resource
def build_index():
    with open("guidelines.txt", encoding="utf-8") as f:
        chunks = [c.strip() for c in f.read().split("\n\n") if c.strip()]
    encoder = SentenceTransformer("all-MiniLM-L6-v2")
    vectors = encoder.encode(chunks, normalize_embeddings=True)
    return chunks, encoder, vectors


def retrieve(query):
    q = encoder.encode([query], normalize_embeddings=True)[0]
    scores = vectors @ q
    return [chunks[i] for i in np.argsort(scores)[::-1][:TOP_K]]


def generate(query, context):
    prompt = (
        "You are a security reviewer. Using ONLY the guidelines below, say whether "
        "the practice is SECURE or INSECURE, name the relevant rule, and give a "
        "one-line fix. If the guidelines do not cover it, say so.\n\n"
        f"Guidelines:\n{context}\n\nPractice: {query}"
    )
    reply = ollama.chat(model=LLM, messages=[{"role": "user", "content": prompt}])
    return reply["message"]["content"]


chunks, encoder, vectors = build_index()

st.set_page_config(page_title="Security Guideline Assistant")
st.title("Security Guideline Assistant")
st.caption("Offline RAG over OWASP and NIST guidelines")

query = st.text_area("Describe a practice or paste a code snippet")

if st.button("Review") and query.strip():
    sources = retrieve(query)
    try:
        with st.spinner("Thinking..."):
            st.write(generate(query, "\n\n".join(sources)))
    except Exception:
        st.warning("Ollama is not running, showing retrieved guidelines only.")
    with st.expander("Retrieved guidelines"):
        for s in sources:
            st.write(s)
