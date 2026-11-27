import streamlit as st
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

TOP_K = 3


@st.cache_resource
def build_index():
    with open("guidelines.txt", encoding="utf-8") as f:
        chunks = [c.strip() for c in f.read().split("\n\n") if c.strip()]
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
    return chunks, vectorizer, vectorizer.fit_transform(chunks)


def retrieve(query):
    scores = cosine_similarity(vectorizer.transform([query]), matrix)[0]
    best = scores.argsort()[::-1][:TOP_K]
    return [(chunks[i], scores[i]) for i in best if scores[i] > 0]


chunks, vectorizer, matrix = build_index()

st.set_page_config(page_title="Security Guideline Assistant")
st.title("Security Guideline Assistant")
st.caption("RAG retrieval over OWASP and NIST guidelines (online demo)")

query = st.text_area("Describe a practice or paste a code snippet")

if st.button("Search") and query.strip():
    results = retrieve(query)
    if not results:
        st.warning("No matching guideline found.")
    for text, score in results:
        st.info(f"{text}\n\nMatch: {score:.0%}")
