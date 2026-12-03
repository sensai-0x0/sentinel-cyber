"""Sentinel → OpenCTI connector: admits analysed incident bundles (ADR 0005, ADR 0006).

The canonical model lives in ``sentinel_udm``; this package never redefines its types.
"""

from __future__ import annotations

from sentinel_cti.admission import Admitted, FailureClass, RejectCode, Rejected, admit

__all__ = ["Admitted", "FailureClass", "RejectCode", "Rejected", "admit"]
