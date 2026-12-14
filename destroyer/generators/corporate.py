"""
Corporate and Directory Rollover Generator Module
================================================

Role in Architecture:
---------------------
Generates candidate passwords modeling human behavior under enterprise password
expiration policies (e.g., Microsoft Active Directory, Entra ID / Azure AD, Okta).
Implements template T5 (Organizational Rollover) and T6 (Directory Cycle Rollover).

Where and How Used:
-------------------
- Instantiated by `destroyer.core.engine.DestroyerEngine` when `include_corporate` is enabled.
- Synthesizes combinations of organization names, administrative default tokens
  ("Welcome", "Admin", "Password"), calendar seasons, full/short months, and fiscal quarters.

Empirical Motivation:
---------------------
When organizations mandate periodic password resets (e.g., every 90 days), users
predictably cycle through seasonal or monthly anchors combined with the active calendar
year and an exclamation mark or symbol to satisfy complexity requirements
(e.g., `Spring2025!`, `Welcome2026#`, `Q12025@`).
"""

from __future__ import annotations

import datetime
from typing import Generator, List
from destroyer.config import AppConfig


class CorporateGenerator:
    """Implements enterprise rotation templates T5 and T6."""

    def __init__(self, corporate_tokens: List[str], config: AppConfig) -> None:
        self.corporate_tokens: List[str] = [t for t in corporate_tokens if t]
        self.cfg: AppConfig = config

    def generate(self) -> Generator[str, None, None]:
        """Stream enterprise and directory rollover candidates."""
        current_year = datetime.datetime.now().year
        years = [str(current_year + offset) for offset in [0, -1, 1, -2, 2]]
        short_years = [f"{(current_year + offset) % 100:02d}" for offset in [0, -1, 1, -2]]
        special_chars = self.cfg.chars
        seasons = self.cfg.seasons
        quarters = self.cfg.quarters
        months = self.cfg.months
        short_months = self.cfg.short_months

        admin_words = ["Welcome", "Admin", "Password"]
        active_corp_tokens = list(dict.fromkeys(self.corporate_tokens + admin_words))

        # Organization / System tokens + Year + Punctuation
        for cw in active_corp_tokens:
            cw_cap = cw.capitalize()
            for yr in years:
                for sym in special_chars[:8]:
                    yield f"{cw_cap}{yr}{sym}"
                    yield f"{cw_cap}@{yr}"
                    yield f"{cw_cap}#{yr}"
                    yield f"{cw_cap}!{yr}"
                    yield f"{cw_cap}{sym}{yr}"
                    yield f"{sym}{cw_cap}{yr}"

        # Seasons + Year + Symbol
        for season in seasons:
            for yr in years[:4]:
                for sym in ["!", "@", "#", "$", "*"]:
                    yield f"{season}{yr}{sym}"
                    yield f"{season}{sym}{yr}"
                    yield f"{season}{yr}"
                    yield f"{season.lower()}{yr}{sym}"

        # Months + Year + Symbol (Active Directory monthly resets)
        for month in (months + short_months):
            for yr in years[:4]:
                for sym in ["!", "@", "#", "$"]:
                    yield f"{month}{yr}{sym}"
                    yield f"{month}@{yr}"
                    yield f"{month}#{yr}"

        # Fiscal quarters
        quarter_years = years + short_years
        for qtr in quarters:
            for yr in quarter_years:
                for sym in ["!", "@", "#", "$"]:
                    yield f"{qtr}{yr}{sym}"
                    yield f"{qtr}@{yr}"
