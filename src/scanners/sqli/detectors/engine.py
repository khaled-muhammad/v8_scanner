"""
SQLi Detector Engine.
Main Orchestrator for SQL Injection Detection.
"""
import logging
from datetime import datetime
from typing import Dict, Any, Optional

import httpx

from src.utils.http_utils import get_headers
from ..payloads import SQLiPayload, SQLiTechnique
from .types import SQLiDetectionResult, DETECTION_THRESHOLDS
from .analyzer import ResponseAnalyzer
from .strategies import DetectionStrategies

logger = logging.getLogger(__name__)

class SQLiDetector:
    """Standard SQL injection detector with multiple detection strategies."""

    def __init__(self, client: httpx.AsyncClient, session_manager: Any = None):
        self.client = client
        self.session_manager = session_manager
        self.analyzer = ResponseAnalyzer(client, session_manager)
        self.time_delay_threshold = 3.0

    async def detect(
        self,
        url: str,
        param: str,
        payload: SQLiPayload,
        method: str = "GET",
        json_mode: bool = False,
        header_inject: bool = False,
    ) -> SQLiDetectionResult:
        """Detect SQL injection vulnerability using a specific payload."""
        result = SQLiDetectionResult()
        result.parameter = param
        result.payload = payload.value
        result.technique = payload.technique

        headers = get_headers(session_manager=self.session_manager, deterministic=True)
        params = {param: payload.value} if method == "GET" and not json_mode else None
        data = {param: payload.value} if method == "POST" and not json_mode else None
        json_data = {param: payload.value} if json_mode else None

        if header_inject:
            headers[param] = payload.value

        try:
            # Baseline
            baseline = await self.analyzer.get_baseline(url, param, method, json_mode)

            start_time = datetime.now()
            # Send Request
            if method == "GET":
                response = await self.client.get(url, params=params, headers=headers)
            else:
                response = await self.client.post(url, params=params if not json_mode else None, data=data, json=json_data, headers=headers)

            elapsed = (datetime.now() - start_time).total_seconds()
            
            # 1. Time-Based Detection
            if payload.technique == SQLiTechnique.TIME_BASED:
                result.time_based_delay = elapsed
                expected = DetectionStrategies.extract_delay_from_payload(payload.value)
                detected, conf, ev = DetectionStrategies.detect_time_based(start_time, elapsed, expected, self.time_delay_threshold)
                if detected:
                    result.is_vulnerable = True
                    result.confidence = conf
                    result.evidence.extend(ev)
                    result.severity = "High"

            # 2. Error-Based Detection
            if not result.is_vulnerable and payload.technique in [SQLiTechnique.ERROR_BASED, SQLiTechnique.STACKED_QUERIES]:
                detected, conf, ev, db = DetectionStrategies.detect_error_based(response.text)
                if detected:
                    result.is_vulnerable = True
                    result.confidence = conf
                    result.evidence.extend(ev)
                    if db: result.db_type = db
                    result.severity = "High"

            # 3. Boolean-Based Detection
            if not result.is_vulnerable and payload.technique == SQLiTechnique.BOOLEAN_BASED:
                opposite = DetectionStrategies.get_opposite_condition(payload.value)
                if opposite:
                    opp_params = {param: opposite} if method == "GET" and not json_mode else None
                    opp_data = {param: opposite} if method == "POST" and not json_mode else None
                    opp_json = {param: opposite} if json_mode else None
                    
                    if method == "GET":
                        opp_resp = await self.client.get(url, params=opp_params, headers=headers)
                    else:
                        opp_resp = await self.client.post(url, params=opp_params if not json_mode else None, data=opp_data, json=opp_json, headers=headers)
                    
                    sig_resp = ResponseAnalyzer.get_response_signature(response)
                    sig_opp = ResponseAnalyzer.get_response_signature(opp_resp)
                    sig_base = ResponseAnalyzer.get_response_signature(baseline["response"])
                    
                    detected, conf, ev = DetectionStrategies.detect_boolean_based(sig_resp, sig_opp, sig_base)
                    
                    result.response_diff = {
                        "normal_vs_baseline": ResponseAnalyzer.compare_signatures(sig_resp, sig_base),
                        "opposite_vs_baseline": ResponseAnalyzer.compare_signatures(sig_opp, sig_base),
                        "normal_vs_opposite": ResponseAnalyzer.compare_signatures(sig_resp, sig_opp),
                    }
                    
                    if detected:
                        result.is_vulnerable = True
                        result.confidence = conf
                        result.evidence.extend(ev)
                        result.boolean_condition = True
                        result.severity = "High"

            # 4. Union-Based Detection
            if not result.is_vulnerable and payload.technique == SQLiTechnique.UNION_BASED:
                detected, conf, ev, data = DetectionStrategies.detect_union_based(response.text)
                if detected:
                    result.is_vulnerable = True
                    result.confidence = conf
                    result.evidence.extend(ev)
                    result.severity = "Critical"
                    result.extracted_data = data

        except Exception as e:
            logger.error(f"Error in SQLi detection: {e}")
            if "database" in str(e).lower() or "sql" in str(e).lower():
                result.is_vulnerable = True
                result.confidence = 40
                result.evidence.append(f"DB Error: {e}")

        # Final Threshold Check
        threshold = DETECTION_THRESHOLDS.get(f"{payload.technique.name.lower()}_based", 40)
        if result.is_vulnerable and result.confidence < threshold:
             result.is_vulnerable = False

        return result
