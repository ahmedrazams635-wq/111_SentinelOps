"""OpenSearch indexing and search. PostgreSQL stays authoritative; raw payloads are not indexed."""
import logging
from functools import lru_cache

from opensearchpy import OpenSearch, helpers
from opensearchpy.exceptions import OpenSearchException

from app.core.config import get_settings
from app.core.errors import Unavailable
from app.models import SecurityEvent

log = logging.getLogger("sentinelops")
_KEYWORDS = ("id", "source_id", "source_type", "category", "action", "outcome", "severity",
             "username", "host", "resource", "process")
MAPPING = {
    "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
    "mappings": {"dynamic": "strict", "properties": {
        **{k: {"type": "keyword"} for k in _KEYWORDS},
        "src_ip": {"type": "ip"}, "dst_ip": {"type": "ip"}, "dst_port": {"type": "integer"},
        "event_time": {"type": "date"}, "description": {"type": "text"},
        "is_synthetic": {"type": "boolean"}, "privileged": {"type": "boolean"}}},
}


@lru_cache
def client() -> OpenSearch | None:
    s = get_settings()
    if not s.opensearch_url:
        return None
    auth = (s.opensearch_user, s.opensearch_password.get_secret_value()) if s.opensearch_user else None
    return OpenSearch(hosts=[s.opensearch_url], http_auth=auth, verify_certs=s.opensearch_verify_certs,
                      timeout=5, max_retries=1)


def document(e: SecurityEvent) -> dict:
    doc = {f: getattr(e, f) for f in (*_KEYWORDS, "src_ip", "dst_ip", "dst_port", "description",
                                      "is_synthetic", "privileged")}
    doc["id"], doc["source_id"], doc["event_time"] = str(e.id), str(e.source_id), e.event_time.isoformat()
    return doc


def ensure_index(os_client: OpenSearch) -> None:
    name = get_settings().opensearch_index
    if not os_client.indices.exists(index=name):
        os_client.indices.create(index=name, body=MAPPING)


def index_events(events: list[SecurityEvent], os_client: OpenSearch | None = None) -> set[str]:
    """Returns the ids that were indexed. Idempotent: the event id is the document id."""
    os_client = os_client or client()
    if os_client is None or not events:
        return set()
    name = get_settings().opensearch_index
    try:
        ensure_index(os_client)
        _, errors = helpers.bulk(os_client, ({"_index": name, "_id": str(e.id), "_source": document(e)}
                                             for e in events), raise_on_error=False)
    except OpenSearchException as exc:
        log.warning("indexing_failed", extra={"error_type": type(exc).__name__, "count": len(events)})
        return set()
    failed = {item["index"]["_id"] for item in errors}
    return {str(e.id) for e in events} - failed


def search(q: str, page: int, page_size: int, category: str | None, severity: str | None,
           os_client: OpenSearch | None = None) -> tuple[list[dict], int]:
    os_client = os_client or client()
    if os_client is None:
        raise Unavailable("Full-text search is not configured")
    filters = [{"term": {k: v}} for k, v in (("category", category), ("severity", severity)) if v]
    body = {
        "from": (page - 1) * page_size, "size": page_size, "track_total_hits": True,
        "sort": [{"event_time": "desc"}],
        # simple_query_string never raises on user syntax and cannot address other indices.
        "query": {"bool": {"filter": filters, "must": [{"simple_query_string": {
            "query": q, "fields": ["description", "username", "host", "action", "resource", "process"],
            "flags": "AND|OR|NOT|PHRASE|PRECEDENCE|WHITESPACE", "default_operator": "and"}}]}},
    }
    try:
        res = os_client.search(index=get_settings().opensearch_index, body=body)
    except OpenSearchException as exc:
        log.warning("search_failed", extra={"error_type": type(exc).__name__})
        raise Unavailable("Search service unavailable") from None
    return [h["_source"] for h in res["hits"]["hits"]], res["hits"]["total"]["value"]
