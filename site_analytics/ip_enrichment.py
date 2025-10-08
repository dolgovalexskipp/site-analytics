"""Lookup utilities for enriching IP addresses with organisation data."""
from __future__ import annotations

from functools import lru_cache
from typing import Dict, Optional

from ipwhois import IPWhois
from ipwhois.exceptions import IPDefinedError, ASNLookupError, HTTPLookupError


@lru_cache(maxsize=1024)
def lookup_org(ip: str) -> Dict[str, Optional[str]]:
    """Return organisation metadata for an IP address using RDAP lookup.

    Parameters
    ----------
    ip:
        The IP address to lookup.

    Returns
    -------
    dict
        Dictionary with organisation name, country and network name when
        available. If a lookup fails, the dictionary contains ``None`` values.
    """

    try:
        whois = IPWhois(ip)
        result = whois.lookup_rdap(depth=1)
    except (IPDefinedError, ASNLookupError, HTTPLookupError, ValueError):
        return {"org": None, "country": None, "network": None}

    network = result.get("network", {}) if isinstance(result, dict) else {}
    entities = result.get("objects", {}) if isinstance(result, dict) else {}

    org_name = None
    if isinstance(entities, dict):
        for entity in entities.values():
            contact = entity.get("contact") if isinstance(entity, dict) else None
            name = contact.get("name") if isinstance(contact, dict) else None
            if name:
                org_name = name
                break

    return {
        "org": org_name or result.get("asn_description"),
        "country": result.get("asn_country_code"),
        "network": network.get("name") if isinstance(network, dict) else None,
    }
