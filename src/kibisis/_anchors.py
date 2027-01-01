"""Algorithmic zero-token entity and anchor extraction for topological graph indexing.

Extracts salient lexical anchors (named entities, technical acronyms, program identifiers,
proper nouns, and salient topical keywords) without requiring generative LLM tokens or external dependencies.
Following zero-token graph construction patterns:
- LGMem: Lightweight Graph Memory (arXiv:2612.48131)
- SparseMem: Topological Sparse Memory Representations (arXiv:2612.47959)
"""

from __future__ import annotations

import re
from typing import AbstractSet, FrozenSet, List, Set

# Standard English & conversational stopwords to ignore as anchor points
STOPWORDS: FrozenSet[str] = frozenset({
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "aren't", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
    "but", "by", "can", "can't", "cannot", "could", "couldn't", "did", "didn't", "do", "does", "doesn't",
    "doing", "don't", "down", "during", "each", "few", "for", "from", "further", "had", "hadn't",
    "has", "hasn't", "have", "haven't", "having", "he", "he'd", "he'll", "he's", "her", "here",
    "here's", "hers", "herself", "him", "himself", "his", "how", "how's", "i", "i'd", "i'll",
    "i'm", "i've", "if", "in", "into", "is", "isn't", "it", "it's", "its", "itself", "let's",
    "me", "more", "most", "mustn't", "my", "myself", "no", "nor", "not", "of", "off", "on", "once",
    "only", "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own", "same",
    "shan't", "she", "she'd", "she'll", "she's", "should", "shouldn't", "so", "some", "such",
    "than", "that", "that's", "the", "their", "theirs", "them", "themselves", "then", "there",
    "there's", "these", "they", "they'd", "they'll", "they're", "they've", "this", "those",
    "through", "to", "too", "under", "until", "up", "very", "was", "wasn't", "we", "we'd", "we'll",
    "we're", "we've", "were", "weren't", "what", "what's", "when", "when's", "where", "where's",
    "which", "while", "who", "who's", "whom", "why", "why's", "with", "won't", "would", "wouldn't",
    "you", "you'd", "you'll", "you're", "you've", "your", "yours", "yourself", "yourselves",
    # Generic conversational filler & common verbs
    "also", "really", "basically", "actually", "just", "like", "well", "maybe", "thing", "things",
    "get", "gets", "got", "make", "makes", "made", "know", "knows", "knew", "want", "wants", "wanted",
    "say", "says", "said", "tell", "tells", "told", "see", "sees", "seen", "saw", "way", "much"
})

# Identifiers, Solicitations, Standards: e.g. DAF27BZ02-DV017, FA8659-27-W-0004, 2612.47959, v0.1.0-alpha.24
_IDENTIFIER_RE = re.compile(r"\b[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)+\b")

# Acronyms & CamelCase / PascalCase terms: e.g. DARPA, ONR, NV012, PageRank, SQLite, GraphRAG, FIPS
_CAMEL_OR_ACRONYM_RE = re.compile(r"\b[A-Z]+[a-z0-9]*[A-Z][a-zA-Z0-9]*\b|\b[A-Z0-9]{2,}\b")

# Multi-word TitleCase phrases: e.g. "Personalized PageRank", "Lion's Head", "Critical Context"
_TITLECASE_PHRASE_RE = re.compile(r"\b[A-Z][a-zA-Z0-9]*(?:'[a-z]+)?(?:\s+[A-Z][a-zA-Z0-9]*(?:'[a-z]+)?)+\b")

# Salient alphanumeric content tokens
_WORD_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{2,}\b")

# Explicit metadata tags: e.g. #topic, tag:foo, category:bar
_TAG_RE = re.compile(r"(?:#|tag:|category:)([a-zA-Z0-9_-]{2,})")


def extract_anchors(text: str) -> Set[str]:
    """Extract normalized topical anchors and entities from text.
    
    Zero-token algorithmic extractor that isolates technical terms, acronyms,
    identifiers, proper phrases, and salient topical keywords.
    """
    if not text:
        return set()

    anchors: Set[str] = set()

    # 1. Identifiers & Solicitations (e.g. 2612.47959, don27bz02-nv012)
    for match in _IDENTIFIER_RE.finditer(text):
        token = match.group(0).lower().strip(".-_")
        if len(token) >= 3 and token not in STOPWORDS:
            anchors.add(token)

    # 2. Acronyms & CamelCase / PascalCase (e.g. pagerank, sqlite, graphrag, onr)
    for match in _CAMEL_OR_ACRONYM_RE.finditer(text):
        token = match.group(0).lower()
        if len(token) >= 2 and token not in STOPWORDS:
            anchors.add(token)

    # 3. Multi-word TitleCase phrases (e.g. personalized pagerank, lion's head)
    for match in _TITLECASE_PHRASE_RE.finditer(text):
        phrase = match.group(0).lower()
        anchors.add(phrase)

    # 4. Explicit tags
    for match in _TAG_RE.finditer(text):
        tag = match.group(1).lower()
        if len(tag) >= 2 and tag not in STOPWORDS:
            anchors.add(tag)

    # 5. Salient content keywords (nouns, technical verbs, domain adjectives)
    for match in _WORD_RE.finditer(text):
        word = match.group(0).lower()
        if len(word) >= 3 and word not in STOPWORDS:
            anchors.add(word)

    return anchors


def compute_anchor_overlap(anchors_a: AbstractSet[str], anchors_b: AbstractSet[str]) -> float:
    """Compute Jaccard similarity score between two anchor sets."""
    if not anchors_a or not anchors_b:
        return 0.0
    intersection = len(anchors_a.intersection(anchors_b))
    if intersection == 0:
        return 0.0
    union = len(anchors_a.union(anchors_b))
    return float(intersection) / float(union)
