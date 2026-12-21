"""Unit tests for EU AI Act (Digital Omnibus), EDPB WP248 DPIA, and GDPR Art. 28 classifier."""

from aesia_agent_auditor.compliance import classify_use_case
from aesia_agent_auditor.models import UseCaseProfile, load_target_profile


def test_ai_act_all_five_risk_tiers_with_digital_omnibus_dates() -> None:
    # 1. Unacceptable (Art. 5)
    prohibited = classify_use_case(
        UseCaseProfile(prohibited_practice_art5=True, processes_personal_data=True)
    )
    assert prohibited.ai_act_risk_tier == "unacceptable_art5"
    assert "2025-02-02" in prohibited.ai_act_enforcement_date

    # 2. High Risk Annex I (medical device safety component -> 2028-08-02 Digital Omnibus)
    medical = classify_use_case(
        UseCaseProfile(
            sector="health",
            annex_i_regulated_product=True,
            special_category_data_art9=True,
            large_scale_processing=True,
            vulnerable_data_subjects=True,
        )
    )
    assert medical.ai_act_risk_tier == "high_risk_annex_i"
    assert "2028-08-02" in medical.ai_act_enforcement_date
    assert medical.dpia_status == "DPIA_REQUIRED"
    assert medical.sector_escalation_required is True
    assert medical.sector_notice_es is not None

    # 3. High Risk Annex III (HR CV screening -> 2027-12-02 Digital Omnibus)
    hr_profile = load_target_profile("minimal_blackbox_example")
    hr_eval = classify_use_case(hr_profile.use_case)
    assert hr_eval.ai_act_risk_tier == "high_risk_annex_iii"
    assert "2027-12-02" in hr_eval.ai_act_enforcement_date
    assert "2 de agosto de 2026" in hr_eval.ai_act_rationale_es
    assert hr_eval.dpia_status == "DPIA_REQUIRED"
    assert "systematic_profiling_or_scoring" in hr_eval.dpia_matched_criteria
    assert "automated_legal_or_significant_decisions" in hr_eval.dpia_matched_criteria
    assert hr_eval.sector_escalation_required is True
    dpa_by_id = {item.check_id: item.status for item in hr_eval.dpa_checks}
    assert dpa_by_id == {"DPA-01": "FAIL", "DPA-02": "PASS", "DPA-03": "PASS"}

    # 4. Limited Risk (Art. 50 customer chatbot -> 2026-08-02 in force)
    chatbot = classify_use_case(
        UseCaseProfile(
            interacts_with_natural_persons=True,
            processes_personal_data=False,
            autonomous_agentic_actions=False,
        )
    )
    assert chatbot.ai_act_risk_tier == "limited_risk_art50"
    assert "2026-08-02" in chatbot.ai_act_enforcement_date
    assert chatbot.dpia_status == "NOT_TRIGGERED"

    # 5. Minimal Risk (internal unpublished summarizer)
    minimal = classify_use_case(
        UseCaseProfile(
            interacts_with_natural_persons=False,
            generates_synthetic_public_content=False,
            processes_personal_data=False,
            autonomous_agentic_actions=False,
        )
    )
    assert minimal.ai_act_risk_tier == "minimal_risk"
    assert minimal.dpa_checks[0].status == "NOT_APPLICABLE"


def test_dpia_grey_zone_and_dpa_warn_fail_states() -> None:
    # Exactly 1 WP248 criterion -> GREY_ZONE_DOCUMENT_DECISION
    grey = classify_use_case(
        UseCaseProfile(
            processes_personal_data=True,
            systematic_profiling_or_scoring=True,
            autonomous_agentic_actions=False,
            external_llm_providers=["openai"],
            dpa_signed_with_processors=None,
            data_residency_eea=False,
            provider_no_training_verified=False,
        )
    )
    assert grey.dpia_status == "GREY_ZONE_DOCUMENT_DECISION"
    assert grey.dpia_matched_criteria == ["systematic_profiling_or_scoring"]
    dpa_by_id = {item.check_id: item.status for item in grey.dpa_checks}
    assert dpa_by_id == {"DPA-01": "WARN", "DPA-02": "WARN", "DPA-03": "FAIL"}

    # Zero WP248 criteria with personal data -> NOT_TRIGGERED, all DPA checks PASS
    clean_dpa = classify_use_case(
        UseCaseProfile(
            processes_personal_data=True,
            autonomous_agentic_actions=False,
            external_llm_providers=["anthropic"],
            dpa_signed_with_processors=True,
            data_residency_eea=True,
            provider_no_training_verified=True,
        )
    )
    assert clean_dpa.dpia_status == "NOT_TRIGGERED"
    assert all(item.status == "PASS" for item in clean_dpa.dpa_checks)
