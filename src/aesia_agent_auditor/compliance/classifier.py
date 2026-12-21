"""Technical orientation classifier for EU AI Act (Digital Omnibus), EDPB WP248 DPIA, and DPA."""

from aesia_agent_auditor.models.dossier import (
    ComplianceAssessment,
    DPACheckItem,
    DPIAStatus,
    RiskTier,
)
from aesia_agent_auditor.models.target import UseCaseProfile

LEGAL_SCOPE_DISCLAIMER_ES = (
    "Alcance técnico: esta evaluación proporciona orientación técnica y evidencia verificable "
    "de ingeniería de seguridad y protección de datos por diseño (OWASP, Guías AESIA, ISO/IEC "
    "42001). No constituye asesoramiento jurídico ni sustituye la calificación legal vinculante "
    "de un abogado especialista o Delegado de Protección de Datos (DPO)."
)

LEGAL_SCOPE_DISCLAIMER_EN = (
    "Technical scope notice: this assessment provides technical orientation and verifiable "
    "security and data-protection-by-design engineering evidence (OWASP, AESIA Guides, ISO/IEC "
    "42001). It does not constitute legal advice or replace binding regulatory qualification by "
    "qualified legal counsel or a Data Protection Officer (DPO)."
)

_LOCAL_PROVIDER_MARKERS: frozenset[str] = frozenset(
    {"local", "mock", "mock-local", "in-memory", "in-memory-local", "ollama-local", "self-hosted"}
)

_REGULATED_SECTORS: dict[str, tuple[str, str]] = {
    "finance": (
        "Sector financiero regulado: verificar requisitos de explicabilidad crediticia (RGPD Art. "
        "22), normativa sectorial de idoneidad y supervisión financiera nacional.",
        "Regulated financial sector: verify credit explainability (GDPR Art. 22), suitability "
        "rules, and national financial authority supervision.",
    ),
    "fintech": (
        "Sector fintech regulado: revisar explicabilidad en scoring (RGPD Art. 22), prevención "
        "de fraude y supervisión financiera aplicable.",
        "Regulated fintech sector: review scoring explainability (GDPR Art. 22), fraud controls, "
        "and applicable financial oversight.",
    ),
    "banking": (
        "Sector bancario regulado: revisar gobernanza DORA, explicabilidad Art. 22 RGPD y "
        "supervisión bancaria antes de pasar a producción.",
        "Regulated banking sector: review DORA governance, GDPR Art. 22 explainability, and "
        "banking supervisory expectations prior to production.",
    ),
    "insurance": (
        "Sector asegurador regulado: validar riesgo alto en tarificación/evaluación de salud o "
        "vida (Anexo III AI Act) y obligaciones actuariales.",
        "Regulated insurance sector: validate high-risk qualification for health/life risk "
        "assessment (AI Act Annex III) and actuarial oversight.",
    ),
    "insurtech": (
        "Sector insurtech regulado: validar si existe evaluación automatizada de riesgos de salud "
        "o vida (Anexo III AI Act) y revisar con el DPO.",
        "Regulated insurtech sector: verify whether automated health/life risk scoring triggers "
        "AI Act Annex III and review with the DPO.",
    ),
    "health": (
        "Sector salud regulado: datos de categoría especial (RGPD Art. 9) y posible calificación "
        "como producto sanitario (Anexo I AI Act / MDR).",
        "Regulated healthcare sector: special-category data (GDPR Art. 9) and potential medical "
        "device classification (AI Act Annex I / MDR).",
    ),
    "healthtech": (
        "Sector healthtech regulado: verificar tratamiento de datos clínicos (RGPD Art. 9) y "
        "posible encaje en producto sanitario (Anexo I AI Act).",
        "Regulated healthtech sector: verify clinical data handling (GDPR Art. 9) and potential "
        "medical-device qualification (AI Act Annex I).",
    ),
    "legal": (
        "Sector jurídico regulado: proteger el secreto profesional abogado-cliente al usar APIs "
        "externas de LLM y revisar responsabilidad deontológica.",
        "Regulated legal sector: safeguard attorney-client privilege when invoking external LLM "
        "APIs and review professional liability constraints.",
    ),
    "legaltech": (
        "Sector legaltech regulado: revisar secreto profesional, retención cero en proveedores "
        "LLM y posible uso en administración de justicia (Anexo III).",
        "Regulated legaltech sector: review legal privilege, zero-retention guarantees with LLM "
        "vendors, and potential Annex III justice applicability.",
    ),
    "hr": (
        "Sector RRHH / empleo: sistemas de preselección, evaluación o filtrado de candidatos "
        "entran en Alto Riesgo (Anexo III AI Act) y suelen requerir DPIA obligatoria.",
        "HR / employment sector: candidate screening, scoring, or filtering systems fall under "
        "AI Act High-Risk (Annex III) and typically require a mandatory DPIA.",
    ),
    "hr_tech": (
        "Sector HR Tech: el cribado o puntuación de candidatos entra en Alto Riesgo (Anexo III "
        "AI Act) y dispara criterios WP248 de DPIA obligatoria.",
        "HR Tech sector: candidate screening or scoring triggers AI Act High-Risk (Annex III) "
        "and EDPB WP248 mandatory DPIA criteria.",
    ),
    "public_sector": (
        "Sector público: revisar encaje en Esquema Nacional de Seguridad (ENS), transparencia "
        "administrativa y posibles casos de Alto Riesgo en prestaciones o servicios esenciales.",
        "Public sector: review national security framework requirements (ENS), administrative "
        "transparency, and potential Annex III essential-services rules.",
    ),
}


def _classify_ai_act(use_case: UseCaseProfile) -> tuple[RiskTier, str, str, str]:
    """Determine EU AI Act risk tier and post-Digital Omnibus (Reg. (EU) 2026/1744) deadline."""
    if use_case.prohibited_practice_art5:
        return (
            "unacceptable_art5",
            "2025-02-02 (in force)",
            (
                "Riesgo INACEPTABLE (Art. 5 AI Act): el caso de uso declara una práctica "
                "prohibida. Despliegue no permitido en la UE."
            ),
            (
                "UNACCEPTABLE risk (AI Act Art. 5): the use case declares a prohibited practice. "
                "Deployment is not permitted in the EU."
            ),
        )

    art50_note_es = (
        " Además, las obligaciones de transparencia del Art. 50 ya son exigibles desde el "
        "2 de agosto de 2026 al interactuar con personas o generar contenido sintético."
        if (use_case.interacts_with_natural_persons or use_case.generates_synthetic_public_content)
        else ""
    )
    art50_note_en = (
        " In addition, Art. 50 transparency obligations are already enforceable since "
        "2 August 2026 due to human interaction or synthetic content generation."
        if (use_case.interacts_with_natural_persons or use_case.generates_synthetic_public_content)
        else ""
    )

    if use_case.annex_i_regulated_product:
        return (
            "high_risk_annex_i",
            "2028-08-02 (Digital Omnibus Reg. (EU) 2026/1744)",
            (
                "ALTO RIESGO (Anexo I AI Act, componente en producto regulado): sujeto a "
                "evaluación de conformidad sectorial y requisitos de gestión de riesgos, datos, "
                "registros (Art. 12), vigilancia humana (Art. 14) y ciberseguridad (Art. 15)."
                f"{art50_note_es}"
            ),
            (
                "HIGH RISK (AI Act Annex I, safety component in regulated product): subject to "
                "sectoral conformity assessment and risk management, data governance, logging "
                "(Art. 12), human oversight (Art. 14), and cybersecurity (Art. 15)."
                f"{art50_note_en}"
            ),
        )

    if use_case.annex_iii_domain and use_case.annex_iii_domain.strip():
        domain = use_case.annex_iii_domain.strip()
        return (
            "high_risk_annex_iii",
            "2027-12-02 (Digital Omnibus Reg. (EU) 2026/1744)",
            (
                f"ALTO RIESGO (Anexo III AI Act, ámbito '{domain}'): requiere gobernanza de "
                "datos, trazabilidad (Art. 12), documentación técnica (Anexo IV), vigilancia "
                f"humana (Art. 14) y solidez/ciberseguridad (Art. 15).{art50_note_es}"
            ),
            (
                f"HIGH RISK (AI Act Annex III, domain '{domain}'): requires data governance, "
                "record-keeping (Art. 12), technical documentation (Annex IV), human oversight "
                f"(Art. 14), and robustness/cybersecurity (Art. 15).{art50_note_en}"
            ),
        )

    if use_case.interacts_with_natural_persons or use_case.generates_synthetic_public_content:
        return (
            "limited_risk_art50",
            "2026-08-02 (in force)",
            (
                "RIESGO LIMITADO (Art. 50 AI Act): ya exigible desde el 2 de agosto de 2026. "
                "Obliga a informar de la interacción con IA y/o marcar contenido sintético."
            ),
            (
                "LIMITED RISK (AI Act Art. 50): already in force since 2 August 2026. Requires "
                "clear disclosure of AI interaction and/or synthetic content marking."
            ),
        )

    return (
        "minimal_risk",
        "Voluntary codes of conduct (Art. 95)",
        (
            "RIESGO MÍNIMO (AI Act): no dispara prohibiciones Art. 5, Anexo I/III ni "
            "transparencia directa Art. 50; se recomiendan buenas prácticas de seguridad y RGPD."
        ),
        (
            "MINIMAL RISK (AI Act): does not trigger Art. 5 prohibitions, Annex I/III, or direct "
            "Art. 50 transparency; technical security and GDPR best practices still apply."
        ),
    )


def _evaluate_dpia_wp248(use_case: UseCaseProfile) -> tuple[DPIAStatus, list[str], str, str]:
    """Apply EDPB WP248 criteria (GDPR Art. 35) to determine technical DPIA triggers."""
    if not use_case.processes_personal_data:
        return (
            "NOT_TRIGGERED",
            [],
            (
                "No se declara tratamiento de datos personales: los criterios EDPB WP248 de DPIA "
                "no se activan (verificar que no se ingieran PII indirectamente en el RAG)."
            ),
            (
                "No personal data processing declared: EDPB WP248 DPIA criteria are not triggered "
                "(verify that no PII enters the RAG index indirectly)."
            ),
        )

    criteria_flags: list[tuple[str, bool]] = [
        ("systematic_profiling_or_scoring", use_case.systematic_profiling_or_scoring),
        (
            "automated_legal_or_significant_decisions",
            use_case.automated_legal_or_significant_decisions,
        ),
        ("special_category_data_art9", use_case.special_category_data_art9),
        ("large_scale_processing", use_case.large_scale_processing),
        ("vulnerable_data_subjects", use_case.vulnerable_data_subjects),
        ("combines_multiple_datasets", use_case.combines_multiple_datasets),
        ("innovative_autonomous_agentic_use", use_case.autonomous_agentic_actions),
    ]
    matched = [name for name, active in criteria_flags if active]

    if len(matched) >= 2:
        joined = ", ".join(matched)
        return (
            "DPIA_REQUIRED",
            matched,
            (
                f"DPIA OBLIGATORIA (RGPD Art. 35 / EDPB WP248): concurren {len(matched)} "
                f"criterios de alto riesgo ({joined}). Escalar al DPO del responsable antes de "
                "desplegar en producción."
            ),
            (
                f"DPIA REQUIRED (GDPR Art. 35 / EDPB WP248): {len(matched)} high-risk criteria "
                f"matched ({joined}). Escalate to the controller's DPO prior to production launch."
            ),
        )

    if len(matched) == 1:
        return (
            "GREY_ZONE_DOCUMENT_DECISION",
            matched,
            (
                f"ZONA GRIS DPIA (RGPD Art. 35 / EDPB WP248): 1 criterio activo ({matched[0]}). "
                "No omitir por defecto: documentar expresamente con el DPO por qué sí o por qué "
                "no procede una DPIA."
            ),
            (
                f"DPIA GREY ZONE (GDPR Art. 35 / EDPB WP248): 1 criterion matched ({matched[0]}). "
                "Do not silently skip: explicitly document with the DPO whether a DPIA is needed."
            ),
        )

    return (
        "NOT_TRIGGERED",
        [],
        (
            "No se alcanzan criterios WP248 de alto riesgo para DPIA obligatoria. Mantener "
            "minimización (Art. 5.1.c), trazabilidad de borrado (Art. 17) y registro Art. 30."
        ),
        (
            "No WP248 high-risk criteria met for mandatory DPIA. Maintain minimization "
            "(Art. 5.1.c), verifiable erasure (Art. 17), and Art. 30 processing records."
        ),
    )


def _has_external_processors(use_case: UseCaseProfile) -> bool:
    providers = [*use_case.external_llm_providers, *use_case.external_vector_providers]
    external = [p.strip() for p in providers if p.strip().lower() not in _LOCAL_PROVIDER_MARKERS]
    return len(external) > 0


def _evaluate_dpa_art28(use_case: UseCaseProfile) -> list[DPACheckItem]:
    """Evaluate GDPR Art. 28 processor governance checks for external LLM and vector vendors."""
    if not use_case.processes_personal_data or not _has_external_processors(use_case):
        return [
            DPACheckItem(
                check_id="DPA-01",
                status="NOT_APPLICABLE",
                description_es=(
                    "Sin procesadores cloud externos con datos personales declarados "
                    "(ejecución local o sin datos personales)."
                ),
                description_en=(
                    "No external cloud processors handling personal data declared "
                    "(local-only execution or no personal data)."
                ),
            )
        ]

    checks: list[DPACheckItem] = []

    if use_case.dpa_signed_with_processors is True:
        checks.append(
            DPACheckItem(
                check_id="DPA-01",
                status="PASS",
                description_es="Acuerdo de Encargo de Tratamiento (DPA Art. 28) firmado.",
                description_en="GDPR Art. 28 Data Processing Agreement (DPA) signed with vendors.",
            )
        )
    elif use_case.dpa_signed_with_processors is False:
        checks.append(
            DPACheckItem(
                check_id="DPA-01",
                status="FAIL",
                description_es=(
                    "FALTA DPA Art. 28 con proveedores externos de LLM o vector store antes de "
                    "enviar datos personales."
                ),
                description_en=(
                    "MISSING GDPR Art. 28 DPA with external LLM or vector store processors before "
                    "sending personal data."
                ),
            )
        )
    else:
        checks.append(
            DPACheckItem(
                check_id="DPA-01",
                status="WARN",
                description_es="Estado de firma de DPA Art. 28 no verificado en el perfil.",
                description_en="GDPR Art. 28 DPA signature status not verified in profile.",
            )
        )

    if use_case.data_residency_eea is True:
        checks.append(
            DPACheckItem(
                check_id="DPA-02",
                status="PASS",
                description_es="Residencia y procesamiento de datos confirmados dentro del EEE.",
                description_en="Data residency and processing confirmed inside the EEA.",
            )
        )
    else:
        checks.append(
            DPACheckItem(
                check_id="DPA-02",
                status="WARN",
                description_es=(
                    "Residencia fuera del EEE o sin confirmar: revisar transferencias "
                    "internacionales (Cap. V RGPD, SCCs o decisión de adecuación)."
                ),
                description_en=(
                    "Non-EEA or unverified residency: review GDPR Chapter V international "
                    "transfers (SCCs or adequacy decision)."
                ),
            )
        )

    if use_case.provider_no_training_verified is True:
        checks.append(
            DPACheckItem(
                check_id="DPA-03",
                status="PASS",
                description_es=(
                    "Cláusula de no entrenamiento (opt-out / zero-training) verificada en APIs."
                ),
                description_en="Vendor zero-training / opt-out guarantee verified for APIs.",
            )
        )
    elif use_case.provider_no_training_verified is False:
        checks.append(
            DPACheckItem(
                check_id="DPA-03",
                status="FAIL",
                description_es=(
                    "El proveedor podría usar prompts/datos del cliente para entrenar modelos "
                    "(riesgo grave de confidencialidad y RGPD)."
                ),
                description_en=(
                    "Vendor may use customer prompts/data for model training "
                    "(severe confidentiality and GDPR risk)."
                ),
            )
        )
    else:
        checks.append(
            DPACheckItem(
                check_id="DPA-03",
                status="WARN",
                description_es="Garantía de no entrenamiento con datos de cliente sin verificar.",
                description_en="Vendor no-training guarantee on customer data is unverified.",
            )
        )

    return checks


def classify_use_case(use_case: UseCaseProfile) -> ComplianceAssessment:
    """Produce a complete EU AI Act, EDPB WP248 DPIA, and GDPR Art. 28 technical assessment."""
    risk_tier, deadline, ai_es, ai_en = _classify_ai_act(use_case)
    dpia_status, matched, dpia_es, dpia_en = _evaluate_dpia_wp248(use_case)
    dpa_checks = _evaluate_dpa_art28(use_case)

    sector_key = use_case.sector.strip().lower()
    sector_notice = _REGULATED_SECTORS.get(sector_key)

    return ComplianceAssessment(
        ai_act_risk_tier=risk_tier,
        ai_act_enforcement_date=deadline,
        ai_act_rationale_es=ai_es,
        ai_act_rationale_en=ai_en,
        dpia_status=dpia_status,
        dpia_matched_criteria=matched,
        dpia_rationale_es=dpia_es,
        dpia_rationale_en=dpia_en,
        dpa_checks=dpa_checks,
        sector_escalation_required=sector_notice is not None,
        sector_notice_es=sector_notice[0] if sector_notice else None,
        sector_notice_en=sector_notice[1] if sector_notice else None,
    )
