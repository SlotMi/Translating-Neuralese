"""Lightweight OpenTelemetry-compatible span exporter for NACP operations."""

import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field


@dataclass
class NACPSpan:
    name: str
    trace_id: str
    span_id: str
    start_ns: int
    end_ns: int = 0
    attributes: dict = field(default_factory=dict)

    def to_otlp_dict(self) -> dict:
        return {
            "name": self.name,
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "startTimeUnixNano": str(self.start_ns),
            "endTimeUnixNano": str(self.end_ns),
            "attributes": [
                {"key": k, "value": {"stringValue": str(v)}}
                for k, v in self.attributes.items()
            ],
        }


class SpanExporter:
    """In-memory / JSONL OpenTelemetry-compatible span collector."""

    def __init__(self):
        self.spans: list[NACPSpan] = []

    @contextmanager
    def start_span(self, name: str, trace_id: str | None = None, **attrs):
        span = NACPSpan(
            name=name,
            trace_id=trace_id or os.urandom(16).hex(),
            span_id=os.urandom(8).hex(),
            start_ns=time.time_ns(),
            attributes=dict(attrs),
        )
        try:
            yield span
        finally:
            span.end_ns = time.time_ns()
            self.spans.append(span)

    def export_json(self) -> str:
        return json.dumps(
            {"resourceSpans": [{"scopeSpans": [{"spans": [s.to_otlp_dict() for s in self.spans]}]}]},
            indent=2,
        )
