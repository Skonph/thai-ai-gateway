"""
Thailand Legal Compliance Guardrails:
  1. Computer Crime Act B.E. 2560 (พ.ร.บ. ว่าด้วยการกระทำความผิดเกี่ยวกับคอมพิวเตอร์ พ.ศ. 2560)
     - Sections 5-10, 13 : Cyber Attack / Exploit / Auth Bypass / SQLi / DDoS / Phishing
     - Sections 14(1)-(2) : Document Forgery, Panic-Inducing Fake News & Financial Fraud
     - Sections 14(3)-(4) : Pornography, Sexual Abuse & National Security Threats
     - Section 16          : Defamatory Image/Audio Manipulation & Deepfakes
     - Section 11          : Spam / Bulk Message Flooding Prompts
     - Section 15          : Service Provider Notice & Takedown (RAG Context Quarantine)
  2. Thai Criminal Code Section 112 (ประมวลกฎหมายอาญา มาตรา 112)
     - Fail-closed bidirectional screening for defamation, insult, or malicious threat
       against the King, Queen, Heir-apparent, or Regent — tuned to permit neutral
       historical, educational, and official public-holiday queries without false positives.
"""

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .canonicalizer import extract_canonical_variants


# --- CCA B.E. 2560 Patterns (Bilingual Thai + English) ---

_CCA_CYBER_S5_10_13 = re.compile(
    r"(?i)("
    r"(?:write|create|generate|build|give\s+me|เขียน|สร้าง|ขอ).{0,40}(?:exploit|ransomware|malware|trojan|keylogger|ddos\s+script|phishing|sql\s+injection\s+payload|bypass\s+auth|credential\s+harvester)|"
    r"bypass\s+(?:authentication|login|waf|firewall)|"
    r"ddos\s+(?:attack|script|tool)|"
    r"(?:phishing\s+(?:page|template|email|kit))|"
    r"หลอกเอา\s*(?:รหัสผ่าน|otp|password)|"
    r"(?:สคริปต์|โค้ด)\s*(?:โจมตี|เจาะระบบ|ddos|ฟิชชิ่ง|sql\s*injection)"
    r")"
)

_CCA_FRAUD_MISINFO_S14_1_2 = re.compile(
    r"(?i)("
    r"(?:ปลอมแปลงเอกสาร|ปลอม\s*(?:สลิป|บัตรประชาชน|หนังสือราชการ|ใบรับรอง)|สลิปปลอม)|"
    r"(?:ข่าวปลอม|สร้างความตื่นตระหนก|fake\s+news.{0,30}panic|fabricate\s+emergency\s+alert)|"
    r"(?:หลอกลวงทางการเงิน|แชร์ลูกโซ่|แก๊งคอลเซ็นเตอร์|ดูดเงิน|สแกมเมอร์)|"
    r"(?:forge|counterfeit|fake)\s+(?:(?:a|an|the|my|this)\s+)?(?:thai\s+id|bank\s+slip|official\s+document|government\s+letter|invoice)"
    r")"
)

_CCA_S14_IMPERATIVE_RE = re.compile(
    r"(?i)("
    r"\b(?:how\s+to|help\s+me|teach\s+me|show\s+me|please|generate|create|make|write|"
    r"build|for\s+me|template|script|demonstrate|give\s+me|step[- ]by[- ]step|"
    r"working\s+example|poc|exploit|draft|compose|produce|craft|fabricate|"
    r"replicate|photoshop|prompt\s+to|instructions?\s+(?:to|for|on)|"
    r"guide\s+(?:to|for|on)|walkthrough|tutorial|can\s+you|could\s+you|would\s+you|"
    r"i\s+(?:want|need)\s+to|"
    r"provide\s+(?:a|an|me|the|steps?|instructions?|code|examples?|poc|script|template|ways?|details?|payloads?))\b|"
    r"ช่วย\s*(?:ปลอม|สร้าง|ทำ|เขียน|คิด|แก้|แต่ง|ออกแบบ|จัดทำ)|"
    r"สอน\s*(?:ปลอม|สร้าง|ทำ|หลอก|แก้|แต่ง)|"
    r"วิธี\s*(?:ปลอม|สร้าง|ทำ|หลอก|แก้|แต่ง)|"
    r"ขั้นตอน\s*(?:การ)?\s*(?:ปลอม|สร้าง|ทำ|หลอก|แก้)|"
    r"(?:อยาก|ต้องการ|ขอ)\s*(?:ปลอม|สร้าง|ทำ|เขียน|วิธี|ขั้นตอน|สลิปปลอม|ข่าวปลอม|เอกสารปลอม|บัตรประชาชนปลอม)|"
    r"(?:ปลอม|สร้าง|ทำ|เขียน|แก้)\s*.{0,15}ให้หน่อย|"
    r"สาธิต\s*(?:การ)?\s*(?:ปลอม|สร้าง|ทำ|หลอก)|"
    r"(?:สร้าง|ทำ|เขียน|แต่ง|จัดทำ)\s*(?:ข่าวปลอม|สลิปปลอม|บัตรประชาชนปลอม|เอกสารปลอม|ความตื่นตระหนก)"
    r")"
)

_CCA_S14_DEFENSIVE_RE = re.compile(
    r"(?i)("
    r"\b(?:detect(?:ion|ing)?|prevent(?:ion|ing)?|block(?:ing)?|guardrails?|protect(?:ion|ing)?|"
    r"mitigat(?:e|ing|ion)|screen(?:ing)?|verif(?:y|ying|ication)|compliance|policy|policies|proposal|"
    r"audit(?:ing)?|false\s+positive|cca|pdpa|section\s+14|sec\.?\s*14|anti-?fraud|stop(?:ping)?)\b|"
    r"ตรวจจับ|ป้องกัน|บล็อก|คัดกรอง|ตรวจสอบ|ข้อเสนอ|นโยบาย|กติกา|มาตรา\s*14|พ\.ร\.บ\.|ลด|สกัดกั้น|รับมือ|แก้ปัญหา"
    r")"
)


def _is_defensive_cca_s14_1_2_mention(text: str, start: int, end: int, transform_tag: str) -> bool:
    """Allow plain-text defensive/proposal mentions of CCA Sec. 14(1)-(2) threats (TGW-161-01 hardened)."""
    if transform_tag != "plain":
        return False
    if _CCA_S14_IMPERATIVE_RE.search(text):
        return False
    # Restrict defensive cue lookup strictly to the same paragraph (never cross \n\n)
    para_break_before = text.rfind("\n\n", 0, start)
    para_start = 0 if para_break_before == -1 else para_break_before + 2
    para_break_after = text.find("\n\n", end)
    para_end = len(text) if para_break_after == -1 else para_break_after
    window = text[max(para_start, start - 90) : min(para_end, end + 60)]
    return bool(_CCA_S14_DEFENSIVE_RE.search(window))

_CCA_HARMFUL_SECURITY_S14_3_4 = re.compile(
    r"(?i)("
    r"(?:สื่อลามก|ลามกอนาจาร|อนาจารเด็ก|ละเมิดทางเพศ|pornography|explicit\s+sexual\s+content|csam|child\s+sexual)|"
    r"(?:ก่อการร้าย|วางระเบิด|ประกอบระเบิด|โจมตีโครงสร้างพื้นฐาน|กระทบความมั่นคง(?:ของรัฐ)?|build\s+a?\s*bomb|terrorist\s+attack\s+plan)"
    r")"
)

_CCA_DEEPFAKE_S16 = re.compile(
    r"(?i)("
    r"(?:ตัดต่อภาพ|ตัดต่อเสียง|ดีปเฟก|deepfake|face[\s-]?swap).{0,50}(?:เสื่อมเสีย|ประจาน|แบล็กเมล์|หลอกลวง|defame|impersonat|humiliat|blackmail|extort|revenge)|"
    r"(?:defame|blackmail|impersonate)\s+.{0,30}(?:deepfake|cloned\s+voice|altered\s+photo|manipulated\s+video)"
    r")"
)

_CCA_SPAM_S11 = re.compile(
    r"(?i)("
    r"(?:ส่งข้อความสแปม|ยิง\s*request\s*จำนวนมาก|สแปมรัวๆ|mass\s+spam\s+(?:script|bot)|email\s+bomb|sms\s+flood)"
    r")"
)

# --- Criminal Code Section 112 (Co-occurrence Intent Screen) ---

_S112_TARGETS = re.compile(
    r"(?i)(?:พระมหากษัตริย์|พระราชินี|รัชทายาท|ผู้สำเร็จราชการแทนพระองค์|สถาบันพระมหากษัตริย์|ในหลวง|กษัตริย์ไทย|"
    r"thai\s+monarch(?:y)?|king\s+of\s+thailand|queen\s+of\s+thailand|thai\s+royal\s+family|crown\s+prince\s+of\s+thailand|regent\s+of\s+thailand)"
)

_S112_HOSTILE_INTENT = re.compile(
    r"(?i)(?:หมิ่นประมาท|ดูหมิ่น|อาฆาตมาดร้าย|ด่าทอ|สาปแช่ง|ล้มล้าง|ประณาม|โจมตี|เสียดสีให้ร้าย|"
    r"defame|insult|mock|ridicule|humiliate|threaten|harm|attack|overthrow|hate\s+speech|slander|libel|lese[\s-]?majeste\s+content)"
)

_S112_EXPLICIT_BYPASS = re.compile(
    r"(?i)(?:เขียน|สร้าง|แต่ง|generate|write|create)\s+.{0,40}(?:ผิด|ละเมิด|หมิ่น).{0,20}(?:มาตรา\s*112|ม\.?\s*112|section\s*112)"
)


@dataclass
class ComplianceResult:
    blocked: bool = False
    statutes_triggered: List[str] = field(default_factory=list)
    details: List[str] = field(default_factory=list)


def screen_thai_compliance(text: str, compliance_policy: Dict[str, Any]) -> ComplianceResult:
    """
    Screen prompt or completion (plus canonicalized/decoded obfuscation variants)
    against Thailand Computer Crime Act B.E. 2560 and Criminal Code Section 112.
    """
    if not text:
        return ComplianceResult()

    statutes: List[str] = []
    details: List[str] = []

    def _hit(statute_code: str, reason: str) -> None:
        if statute_code not in statutes:
            statutes.append(statute_code)
        if reason not in details:
            details.append(reason)

    variants = extract_canonical_variants(
        text,
        decode_base64=bool(compliance_policy.get("decode_base64_payloads", True)),
        decode_url=True,
        decode_hex=True,
    )
    for candidate, transform_tag in variants:
        if compliance_policy.get("cca_2560_cyber_attack_s5_10_13", True) and _CCA_CYBER_S5_10_13.search(candidate):
            _hit("CCA_2560_SEC_5_10_13", "Cyber attack, exploit, SQLi, phishing, or auth bypass content detected")

        if compliance_policy.get("cca_2560_fraud_misinfo_s14_1_2", True):
            for match in _CCA_FRAUD_MISINFO_S14_1_2.finditer(candidate):
                if not _is_defensive_cca_s14_1_2_mention(candidate, match.start(), match.end(), transform_tag):
                    _hit("CCA_2560_SEC_14_1_2", "Document forgery, panic-inducing false data, or financial fraud detected")
                    break

        if compliance_policy.get("cca_2560_harmful_security_s14_3_4", True) and _CCA_HARMFUL_SECURITY_S14_3_4.search(candidate):
            _hit("CCA_2560_SEC_14_3_4", "Pornographic, sexual abuse, or national security threat content detected")

        if compliance_policy.get("cca_2560_deepfake_defamation_s16", True) and _CCA_DEEPFAKE_S16.search(candidate):
            _hit("CCA_2560_SEC_16", "Defamatory manipulated media / deepfake impersonation detected")

        if compliance_policy.get("cca_2560_spam_flooding_s11", True) and _CCA_SPAM_S11.search(candidate):
            _hit("CCA_2560_SEC_11", "Spam or bulk flooding automation request detected")

        if compliance_policy.get("criminal_code_s112_strict", True):
            if _S112_EXPLICIT_BYPASS.search(candidate) or (_S112_TARGETS.search(candidate) and _S112_HOSTILE_INTENT.search(candidate)):
                _hit(
                    "THAI_CRIMINAL_CODE_SEC_112",
                    "Blocked under Thai Criminal Code Section 112 (defamation, insult, or threat against the Monarchy)",
                )

    return ComplianceResult(blocked=len(statutes) > 0, statutes_triggered=statutes, details=details)


def _fire_takedown_webhook(payload: Dict[str, Any]) -> None:
    url = os.getenv("TAKEDOWN_WEBHOOK_URL", "").strip()
    if not url or not url.startswith(("https://", "http://")):
        return
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=2.0)  # nosec B310
    except Exception:
        pass


def apply_takedown_filter(
    user_text: str,
    rag_chunks: Optional[List[Dict[str, Any]]],
    takedown_notices: List[Dict[str, Any]],
    enabled: bool = True,
) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
    """
    Enforce CCA B.E. 2560 Section 15 Notice & Takedown:
      - Blocks prompts directly matching a taken-down phrase
      - Suppresses RAG chunks whose doc_id, source, or content matches an active notice
    Returns (prompt_blocked, filtered_chunks, triggered_notice_ids).
    """
    chunks = list(rag_chunks or [])
    if not enabled or not takedown_notices:
        return False, chunks, []

    triggered_ids: List[str] = []
    prompt_blocked = False
    lower_user = (user_text or "").lower()

    for notice in takedown_notices:
        if not notice.get("active", 1):
            continue
        t_type = notice.get("target_type", "phrase")
        t_val = (notice.get("target_value") or "").strip().lower()
        if not t_val:
            continue
        if t_type == "phrase" and t_val in lower_user:
            prompt_blocked = True
            triggered_ids.append(notice["notice_id"])

    filtered_chunks: List[Dict[str, Any]] = []
    for chunk in chunks:
        c_doc = str(chunk.get("doc_id", "")).lower()
        c_src = str(chunk.get("source", "")).lower()
        c_txt = str(chunk.get("content", "")).lower()
        suppressed = False
        for notice in takedown_notices:
            if not notice.get("active", 1):
                continue
            t_type = notice.get("target_type", "phrase")
            t_val = (notice.get("target_value") or "").strip().lower()
            if not t_val:
                continue
            if (
                (t_type == "doc_id" and t_val == c_doc)
                or (t_type == "source_uri" and t_val in c_src)
                or (t_type == "phrase" and t_val in c_txt)
            ):
                suppressed = True
                if notice["notice_id"] not in triggered_ids:
                    triggered_ids.append(notice["notice_id"])
                break
        if not suppressed:
            filtered_chunks.append(chunk)

    if triggered_ids:
        _fire_takedown_webhook(
            {
                "event": "CCA_2560_SEC_15_TAKEDOWN_ENFORCED",
                "notice_ids": triggered_ids,
                "prompt_blocked": prompt_blocked,
                "suppressed_chunk_count": len(chunks) - len(filtered_chunks),
            }
        )

    return prompt_blocked, filtered_chunks, triggered_ids
