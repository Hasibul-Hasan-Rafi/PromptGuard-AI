import re

path = "backend/fastapi_app.py"
content = open(path, "r", encoding="utf-8").read()

old_analyze_section = """    # ── Legacy /analyze Route ────────────────────────────────────────────────
    @app.post("/analyze")
    async def post_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named text is required."},
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content={"error": "The text field must be a string."},
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        detection = detect_prompt_injection(text)
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        # Record event in event store
        get_global_event_store().record_event(
            outcome="DETECTED" if detection.status == "flagged" else "NO_KNOWN_PATTERN",
            matched_rule_ids=detection.matched_rule_ids,
            attack_category=None,
            risk_level=None,
            risk_score=None,
            defense_action=None,
            defense_status=None,
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=elapsed_ms,
            explanation_available=False,
            client_ip=client_ip,
            request_id=request_id,
        )

        return JSONResponse(
            status_code=200,
            content={
                "status": detection.status,
                "matched_rule_ids": list(detection.matched_rule_ids),
            },
        )

    # ── V2 /v2/analyze Route ─────────────────────────────────────────────────
    @app.post("/v2/analyze")
    async def post_v2_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=True)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "missing_text"),
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_text_type"),
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        try:
            detection = detect_prompt_injection(text)
        except Exception:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        response_payload = v2_detection_payload(detection)
        if response_payload is None:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "invalid_analysis_result"),
            )

        has_explanation = False
        def_action = None
        def_status = None
        fwd_status = "PROHIBITED_LOCAL_ONLY"
        def_reason = None
        def_san_method = None

        if payload.get("explain") is True or payload.get("defense") is True:
            try:
                defense_mode = payload.get("defense_policy") or payload.get("policy")
                pipeline_result = FiveLayerPipeline().scan(
                    text=text,
                    defense_mode=str(defense_mode) if defense_mode else None,
                )
                if payload.get("explain") is True and pipeline_result.structured_explanation is not None:
                    response_payload["evidence"]["explanation"] = (
                        pipeline_result.structured_explanation.to_dict()
                    )
                    has_explanation = True
                if payload.get("defense") is True and pipeline_result.defense_decision is not None:
                    response_payload["evidence"]["defense"] = (
                        pipeline_result.defense_decision.to_dict()
                    )
                    def_action = pipeline_result.defense_decision.defense_action.value
                    def_status = pipeline_result.defense_decision.defense_status.value
                    fwd_status = pipeline_result.defense_decision.forwarding_status.value
                    def_reason = pipeline_result.defense_decision.reason_code
                    def_san_method = pipeline_result.defense_decision.sanitization_method
            except Exception:
                pass

        outcome_str = "DETECTED" if detection.status == "flagged" else "NO_KNOWN_PATTERN"

        get_global_event_store().record_event(
            outcome=outcome_str,
            matched_rule_ids=detection.matched_rule_ids,
            attack_category=None,
            risk_level=None,
            risk_score=None,
            defense_action=def_action,
            defense_status=def_status,
            forwarding_status=fwd_status,
            latency_ms=elapsed_ms,
            explanation_available=has_explanation,
            client_ip=client_ip,
            request_id=request_id,
            reason_code=def_reason,
            sanitization_method=def_san_method,
        )

        return JSONResponse(status_code=200, content=response_payload)"""

new_analyze_section = """    # ── Legacy /analyze Route ────────────────────────────────────────────────
    @app.post("/analyze")
    async def post_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named text is required."},
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content={"error": "The text field must be a string."},
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        try:
            pipeline_result = FiveLayerPipeline().scan(text=text)
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "An internal error prevented safe prompt analysis."},
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        legacy = pipeline_result.to_legacy_result()

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        try:
            get_global_event_store().record_event(
                outcome=outcome_str,
                matched_rule_ids=pipeline_result.matched_rule_ids,
                attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                risk_score=None,
                defense_action=def_action,
                defense_status=def_status,
                forwarding_status=fwd_status,
                latency_ms=elapsed_ms,
                explanation_available=bool(pipeline_result.structured_explanation),
                client_ip=client_ip,
                request_id=request_id,
                reason_code=def_reason,
                sanitization_method=def_san_method,
            )
        except Exception:
            pass

        return JSONResponse(
            status_code=200,
            content={
                "status": legacy.status,
                "matched_rule_ids": list(legacy.matched_rule_ids),
            },
        )

    # ── V2 /v2/analyze Route ─────────────────────────────────────────────────
    @app.post("/v2/analyze")
    async def post_v2_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=True)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "missing_text"),
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_text_type"),
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        session_id = payload.get("session_id")
        indirect_file = payload.get("indirect_file")
        indirect_url = payload.get("indirect_url")
        defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))

        try:
            pipeline_result = FiveLayerPipeline().scan(
                text=text,
                session_id=str(session_id) if session_id else None,
                indirect_file=indirect_file,
                indirect_url=str(indirect_url) if indirect_url else None,
                defense_mode=defense_mode,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        try:
            get_global_event_store().record_event(
                outcome=outcome_str,
                matched_rule_ids=pipeline_result.matched_rule_ids,
                attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                risk_score=None,
                defense_action=def_action,
                defense_status=def_status,
                forwarding_status=fwd_status,
                latency_ms=elapsed_ms,
                explanation_available=bool(pipeline_result.structured_explanation),
                client_ip=client_ip,
                request_id=request_id,
                reason_code=def_reason,
                sanitization_method=def_san_method,
            )
        except Exception:
            pass

        return JSONResponse(status_code=200, content=pipeline_result.to_v2_payload())"""

# Normalize newlines for matching
content_norm = content.replace("\r\n", "\n")
old_norm = old_analyze_section.replace("\r\n", "\n")
new_norm = new_analyze_section.replace("\r\n", "\n")

if old_norm in content_norm:
    updated = content_norm.replace(old_norm, new_norm)
    with open(path, "w", encoding="utf-8") as f:
        f.write(updated)
    print("Successfully replaced analyze section in fastapi_app.py")
else:
    print("Could not find old_analyze_section in content_norm")

