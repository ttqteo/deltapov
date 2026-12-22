"""Observability for the deltapov pipeline.

3-layer recorder so a single pilot run leaves enough trace to debug, and a
30-CVE batch leaves enough metrics to aggregate. See ``recorder.RunRecorder``.
"""
from .recorder import NullRecorder, RunRecorder, derive_batch_label

__all__ = ["RunRecorder", "NullRecorder", "derive_batch_label"]
