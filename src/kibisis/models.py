"""Data models for Kibisis encrypted memory vault and concurrency leases."""

from __future__ import annotations

import time
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EpistemicState(str, Enum):
    """Discrete epistemic status for cognitive assertions."""
    CANDIDATE = "candidate"          # Unverified hypothesis / provisional ingestion
    VERIFIED = "verified"            # Corroborated or empirically verified fact
    DISPUTED = "disputed"            # Contested or conflicting observation
    REVOKED = "revoked"              # Deprecated, superseded, or rejected assertion


class MemoryEntity(BaseModel):
    """An individual memory item stored in the vault."""
    category: str = Field(description="Category namespace (e.g. general, convention, insight).")
    key: str = Field(description="Unique key within the category and scope.")
    content: str = Field(description="Textual payload of the memory.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata dictionary.")
    id: Optional[int] = Field(default=None, description="Internal database ID.")
    version: int = Field(default=1, ge=1, description="Entity version counter.")
    archived: bool = Field(default=False, description="Whether the entity is soft-deleted.")
    created_at: float = Field(default_factory=time.time, description="Creation timestamp (system time).")
    updated_at: float = Field(default_factory=time.time, description="Last update timestamp (system time).")
    
    # Atlas Rubric Mark: Epistemic State
    epistemic_state: EpistemicState = Field(
        default=EpistemicState.VERIFIED,
        description="Discrete epistemic status (candidate, verified, disputed, revoked)."
    )
    
    # Atlas Rubric Mark: Bi-Temporal Validity
    valid_from: Optional[float] = Field(
        default=None,
        description="Real-world valid time start (epoch timestamp)."
    )
    valid_until: Optional[float] = Field(
        default=None,
        description="Real-world valid time end/expiration (epoch timestamp)."
    )
    
    # Atlas Rubric Mark: Scope Enforced in Retrieval
    scope: str = Field(
        default="default",
        description="Isolation scope partition (workspace, tenant, or project identifier)."
    )

    # Post-Retrieval Ownership Validation (MemLeak defense)
    tenant_sig: Optional[str] = Field(
        default=None,
        description="HMAC-SHA256 signature for post-retrieval tenant ownership validation."
    )

    # Provenance: who put the fact here, and how sure they were.
    origin: str = Field(
        default="unknown",
        description="Where the entry came from: user, model, tool, import, or unknown (predates provenance).",
    )
    source_ref: Optional[str] = Field(default=None, description="Opaque pointer to the source (session/turn, tool call, file).")
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Writer's confidence in [0, 1], if stated.")

    # Directional Supersession Linkage
    supersedes: Optional[str] = Field(
        default=None,
        description="Target entity identifier (category:key or key) superseded and invalidated by this assertion."
    )
    superseded_by: Optional[str] = Field(
        default=None,
        description="Successor entity identifier that supersedes and replaces this assertion."
    )

    def to_context_item(
        self,
        pinned: bool = False,
        priority: int = 1,
        role: str = "system",
    ) -> Dict[str, Any]:
        """Convert memory entity to a dictionary compatible with Harpe ContextItem."""
        meta = self.metadata.copy() if self.metadata else {}
        meta.setdefault("category", self.category)
        meta.setdefault("key", self.key)
        meta.setdefault("scope", self.scope)
        state_val = self.epistemic_state.value if isinstance(self.epistemic_state, EpistemicState) else str(self.epistemic_state)
        meta.setdefault("epistemic_state", state_val)
        if self.valid_from is not None:
            meta["valid_from"] = self.valid_from
        if self.valid_until is not None:
            meta["valid_until"] = self.valid_until
        if self.supersedes:
            meta["supersedes"] = self.supersedes
        if self.superseded_by:
            meta["superseded_by"] = self.superseded_by
        meta["created_at"] = self.created_at
        meta["updated_at"] = self.updated_at
        return {
            "id": f"kibisis_{self.category}_{self.key}",
            "item_id": f"kibisis_{self.category}_{self.key}",
            "content": self.content,
            "role": role,
            "priority": priority,
            "pinned": pinned,
            "metadata": meta,
        }


class EncryptedEnvelope(BaseModel):
    """Encrypted data envelope carrying ciphertext and KDF/cipher parameters."""
    cipher: str = Field(default="aes-256-gcm", description="Cipher identifier.")
    kdf: str = Field(default="pbkdf2-sha256", description="Key derivation function.")
    iterations: int = Field(
        default=100_000,
        ge=1,
        le=5_000_000,
        description=(
            "PBKDF2 iteration count. Envelopes written before this field existed used 100,000. The upper bound "
            "stops a tampered row from dictating an unbounded KDF cost before the tag check can reject it."
        ),
    )
    salt_b64: str = Field(description="Base64-encoded KDF salt.")
    nonce_b64: str = Field(description="Base64-encoded cipher initialization nonce/IV.")
    ciphertext_b64: str = Field(description="Base64-encoded ciphertext.")
    tag_b64: str = Field(default="", description="Base64-encoded authentication tag if separated.")
    binding: Optional[str] = Field(
        default=None,
        description=(
            "Associated data the ciphertext is bound to. 'entry-v2': the entry's scope, category and key, so the "
            "envelope cannot be moved to another entry. None: not bound (written by Kibisis 0.1.0a5 or earlier)."
        ),
    )


class Lease(BaseModel):
    """Concurrency lease representing exclusive lock ownership with a fencing token."""
    resource: str = Field(description="Resource identifier.")
    holder_id: str = Field(description="Identifier of the lease holder.")
    fencing_token: int = Field(ge=1, description="Monotonically increasing fencing counter.")
    acquired_at: float = Field(description="Unix timestamp when lease was granted.")
    expires_at: float = Field(description="Unix timestamp when lease expires (wall clock, shared across processes).")
    local_deadline: Optional[float] = Field(
        default=None,
        description=(
            "time.monotonic() deadline in the process that acquired or renewed the lease. Set by the coordinator; "
            "None for a lease read back from the table. Not meaningful in any other process."
        ),
    )

    @property
    def is_expired(self) -> bool:
        """Whether the lease has passed its expiration time by the wall clock."""
        return time.time() >= self.expires_at

    @property
    def is_locally_expired(self) -> bool:
        """Whether the acquiring process's monotonic clock has passed the deadline.

        Immune to wall-clock steps, so a holder can stop writing when its own TTL has run out even
        if the shared ``expires_at`` still looks live. Falls back to :attr:`is_expired` when the
        lease was not acquired in this process.
        """
        if self.local_deadline is None:
            return self.is_expired
        return time.monotonic() >= self.local_deadline


class AuditEvent(BaseModel):
    """Tamper-evident audit event recording memory mutations."""
    sequence: int = Field(ge=1, description="Monotonically increasing sequence number.")
    timestamp: float = Field(default_factory=time.time, description="Timestamp of event recording.")
    action: str = Field(description="Mutation action (e.g. put, update, archive, tombstone, purge).")
    category: str = Field(description="Target category.")
    key: str = Field(description="Target key.")
    scope: str = Field(default="default", description="Target scope.")
    value_sha256: str = Field(default="", description="SHA-256 digest of payload content.")
    prev_hash: str = Field(description="SHA-256 hash of previous audit event in chain.")
    event_hash: str = Field(description="SHA-256 hash of this event.")
    author_id: Optional[str] = Field(default=None, description="Identifier of author or agent.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional context metadata.")
    format: int = Field(
        default=4,
        ge=1,
        description=(
            "Hash layout the row was written under. 1 and 2: ':'-joined fields, metadata not covered. "
            "3: canonical JSON array including a digest of the metadata. "
            "4: canonical JSON array with per-row salted SHA-256 commitments (redactable)."
        ),
    )
    commitment_salt: Optional[str] = Field(
        default=None,
        description="Per-row 32-byte lowercase hex salt for format 4 commitments (None when redacted or format < 4).",
    )
    locator_commitment: Optional[str] = Field(
        default=None,
        description="Format 4 salted SHA-256 commitment to (scope, category, key).",
    )
    value_commitment: Optional[str] = Field(
        default=None,
        description="Format 4 salted SHA-256 commitment to value_sha256.",
    )
    meta_commitment: Optional[str] = Field(
        default=None,
        description="Format 4 salted SHA-256 commitment to canonical metadata_json.",
    )
    redacted: bool = Field(
        default=False,
        description="True once a principal redaction cleared this row's clear-text fields.",
    )


class SearchResult(BaseModel):
    """Result item returned from full-text search query."""
    entity: MemoryEntity
    rank_score: float = Field(default=0.0, description="Relevance score (e.g. BM25 rank).")
    snippet: str = Field(default="", description="Highlighted contextual match snippet.")


class SearchHit(BaseModel):
    """An entry that matched a search, without its content: what ``search_keys`` returns."""
    id: int = Field(description="Row id of the entry.")
    category: str = Field(description="Category of the entry.")
    key: str = Field(description="Key of the entry.")
    scope: str = Field(default="default", description="Scope of the entry.")
    rank_score: float = Field(default=0.0, description="Relevance score (BM25 rank, as in SearchResult: lower is better).")


class WithheldEntry(BaseModel):
    """An entry ``recall`` matched but did not return, and why (K-R3/K-R4). Carries no content, unless the
    caller asked ``recall`` for digests (``withheld_digest_chars``), and then only below the gate."""
    ref: str = Field(description="``category:key`` of the withheld entry.")
    reason: str = Field(description="``conflict_unresolved``, ``below_gate`` or ``stale``.")
    sources: List[str] = Field(default_factory=list, description="For a conflict: the refs it conflicts with.")
    coverage_bp: Optional[int] = Field(
        default=None, description="Below the gate: share of the query's words the entry matched, in basis points."
    )
    rank: Optional[int] = Field(
        default=None, description="Below the gate: the entry's position among the matches in BM25 order, from 1."
    )
    updated_at: Optional[float] = Field(default=None, description="Below the gate: when the entry was last written.")
    digest: Optional[str] = Field(
        default=None,
        description="Below the gate, and only when asked for: the first characters of the content, on one line.",
    )


class RecallResult(BaseModel):
    """What ``recall`` returned, what it withheld, and a receipt of how it decided (K-R3..K-R5)."""
    results: List[SearchResult] = Field(default_factory=list)
    withheld: List[WithheldEntry] = Field(default_factory=list)
    receipt: Dict[str, Any] = Field(default_factory=dict)


class EntityEdge(BaseModel):
    """A directed, bitemporal relationship between two memory entities in the topological graph."""
    source_category: str = Field(description="Category of the origin entity.")
    source_key: str = Field(description="Key of the origin entity.")
    target_category: str = Field(description="Category of the destination entity.")
    target_key: str = Field(description="Key of the destination entity.")
    relation: str = Field(default="related_to", description="Relationship type (e.g. co_occurs_with, derives_from, supersedes).")
    weight: float = Field(default=1.0, ge=0.0, description="Association strength or edge weight.")
    valid_from: Optional[float] = Field(default=None, description="Real-world valid time start (epoch timestamp).")
    valid_until: Optional[float] = Field(default=None, description="Real-world valid time expiration (epoch timestamp).")
    scope: str = Field(default="default", description="Partition scope.")
    origin: str = Field(default="algorithm", description="Edge source: algorithm, model, user.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Edge context metadata.")
    created_at: float = Field(default_factory=time.time, description="Creation timestamp.")


class ConsolidationAction(str, Enum):
    """Discrete action type proposed during an offline Think/Dream consolidation cycle."""
    SUPERSEDE = "supersede"      # Fact clash / temporal update invalidating prior fact
    SYNTHESIZE = "synthesize"    # High-level conceptual derivation from entity cluster
    LINK = "link"                # Topologic association between related entities
    RETIRE = "retire"            # Expired transient fact


class ConsolidationProposal(BaseModel):
    """A proposed non-destructive consolidation action generated during a Think/Dream cycle."""
    action: ConsolidationAction
    scope: str = Field(default="default", description="Partition scope for this proposal.")
    target_category: str = Field(default="general", description="Target category.")
    target_key: str = Field(description="Key of target or new entity.")
    source_keys: List[str] = Field(default_factory=list, description="Source entities underpinning this proposal.")
    proposed_content: Optional[str] = Field(default=None, description="Synthesized content for new entity.")
    proposed_relation: Optional[str] = Field(default=None, description="Relation type if action is LINK.")
    rationale: str = Field(description="Explanation of why this action is proposed.")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence score.")
    epistemic_state: EpistemicState = Field(default=EpistemicState.CANDIDATE, description="Proposed epistemic state.")
    origin: str = Field(default="model", description="Proposal generator origin.")
    created_at: float = Field(default_factory=time.time, description="Proposal creation timestamp.")
