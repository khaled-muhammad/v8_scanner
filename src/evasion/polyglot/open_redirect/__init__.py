"""Open Redirect Module - Elite"""
from .payloads import PAYLOADS, get_all_payloads as get_base, get_category
from .advanced import BASIC, PROTOCOL, URL_ENCODING, DOMAIN_BYPASS, UNICODE, PARSER_TRICKS, get_all_payloads as get_advanced

def get_all_payloads() -> list:
    return list(set(get_base()) | set(get_advanced()))

__all__ = ['PAYLOADS', 'get_category', 'BASIC', 'PROTOCOL', 'URL_ENCODING', 'DOMAIN_BYPASS', 'UNICODE', 'PARSER_TRICKS', 'get_all_payloads']
