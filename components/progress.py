"""Scan progress UI helper component."""

from __future__ import annotations

import streamlit as st


class ScanProgressWidget:
    """Live Streamlit progress tracker for the 13-step scanning pipeline."""

    def __init__(self, total_steps: int) -> None:
        self.total_steps = total_steps
        self.status_box = st.empty()
        self.progress_bar = st.progress(0)
        self.metrics_box = st.empty()

    def update(self, module_name: str, completed: int, total: int) -> None:
        pct = int((completed / total) * 100) if total else 0
        self.progress_bar.progress(min(pct, 100))
        self.status_box.info(
            f"**Current Module:** {module_name}  |  **Status:** Running safe checks...  |  **Progress:** {pct}%"
        )
        self.metrics_box.caption(f"Completed modules: {completed} / {total}")

    def complete(self, duration_seconds: float, errors: list[str]) -> None:
        self.progress_bar.progress(100)
        self.status_box.success(
            f"**Scan Complete** in {duration_seconds}s ({self.total_steps}/{self.total_steps} modules executed)."
        )
        if errors:
            self.metrics_box.warning("Non-fatal module notices: " + " | ".join(errors))
        else:
            self.metrics_box.caption("All modules finished with zero internal errors.")
