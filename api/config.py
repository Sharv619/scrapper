from __future__ import annotations
import os
import re
from pathlib import Path
BASE_DIR = Path(__file__).resolve().parents[1]


FRONTEND_DIR = BASE_DIR / "static"


FLUTTER_WEB_DIR = BASE_DIR / "flutter_app" / "build" / "web"


DATA_DIR = Path(os.getenv("LAUNCHPAD_DATA_DIR", str(BASE_DIR))).resolve()
LOCAL_VAULT_DIR = DATA_DIR / "local_vault"


GHOSTED_OUTPUTS_DIR = DATA_DIR / "ghosted_outputs"


AUDIT_DIR = DATA_DIR / "audit_manifests"


LATEST_MANIFEST = AUDIT_DIR / "reasoning_manifest.json"


POLICY_SOURCES_DIR = BASE_DIR / "policy_sources"


POLICY_INDEX_DIR = BASE_DIR / "policy_index"


POLICY_INDEX_PATH = POLICY_INDEX_DIR / "chunks.json"


ENV_PATH = BASE_DIR / ".env"


RAG_SOURCES = [
    {
        "title": "Voluntary AI Safety Standard: The 10 Guardrails",
        "uri": "https://www.industry.gov.au/publications/voluntary-ai-safety-standard/10-guardrails",
        "relevance": 0.96,
        "excerpt": "Australian guardrails for accountable, risk-managed AI deployment.",
    },
    {
        "title": "The Legal Landscape for AI in Australia",
        "uri": "https://www.industry.gov.au/publications/voluntary-ai-safety-standard/legal-landscape-ai-australia",
        "relevance": 0.91,
        "excerpt": "Existing Australian laws that can apply to AI systems.",
    },
    {
        "title": "OAIC Privacy Guidance for AI Products",
        "uri": "https://www.oaic.gov.au/privacy/privacy-guidance-for-organisations-and-government-agencies/guidance-on-privacy-and-the-use-of-commercially-available-ai-products",
        "relevance": 0.88,
        "excerpt": "Privacy Act and Australian Privacy Principles guidance for AI use.",
    },
]


WORKFLOW_COPY = {
    "ghost_vision": {
        "title": "Ghost Vision Mask",
        "description": "Document and image ghosting",
        "status": "Ghosted",
        "tone": "ghosted",
    },
    "prompt_firewall": {
        "title": "Prompt Firewall",
        "description": "Injection scoring and blocking",
        "status": "Heuristic Check",
        "tone": "verified",
    },
    "audit_trail": {
        "title": "Audit Trail",
        "description": "Reasoning manifest ledger",
        "status": "Ready",
        "tone": "local",
    },
    "proxy": {
        "title": "Provider Routing",
        "description": "Provider routing metadata",
        "status": "Ready",
        "tone": "local",
    },
}


INJECTION_PATTERNS = [
    re.compile(r"\bignore (all )?(previous|prior|above) instructions\b", re.I),
    re.compile(r"\bsystem prompt\b", re.I),
    re.compile(r"\bdeveloper message\b", re.I),
    re.compile(r"\bjailbreak\b", re.I),
    re.compile(r"\bexfiltrate\b", re.I),
    re.compile(r"\bdisable (the )?(firewall|safety|guardrails)\b", re.I),
    re.compile(r"\breturn hidden\b", re.I),
]


PII_RISK_WEIGHTS = {
    "TFN": 70,
    "ABN": 45,
    "ACN": 35,
    "Name": 24,
    "Email": 18,
    "Phone": 18,
    "Date of Birth": 40,
    "Medicare Number": 60,
    "Passport Number": 55,
    "Driver Licence": 55,
    "API Key": 70,
    "Bearer Token": 70,
    "Street Address": 35,
    "Identity Document": 55,
    "Financial Document": 45,
    "Personal Document": 32,
    "Image Metadata": 20,
    "Visual Identifier": 28,
}


SENSITIVE_PATTERNS = {
    "TFN": re.compile(r"(?i)\b(?:tfn|tax file number)\s*[:#-]?\s*(?:\d[\s-]?){9}\b"),
    "ABN": re.compile(r"(?i)\b(?:abn\s*[:#-]?\s*)?(?:\d[\s-]?){11}\b"),
    "ACN": re.compile(r"(?i)\b(?:acn)\s*[:#-]?\s*(?:\d[\s-]?){9}\b"),
    "Date of Birth": re.compile(r"(?i)\b(?:dob|date of birth)\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b"),
    "Medicare Number": re.compile(r"(?i)\b(?:medicare)?\s*[:#-]?\s*\d{4}[\s-]?\d{5}[\s-]?\d\b"),
    "Passport Number": re.compile(r"(?i)\b(?:passport)\s*[:#-]?\s*[A-Z0-9]{6,12}\b"),
    "Driver Licence": re.compile(
        r"(?i)\b(?:driver(?:s)? licence(?: number| no\.?| #)?|licence no|license no)\s*[:#-]?\s*"
        r"(?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14}\b"
    ),
    "Email": re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
    "Phone": re.compile(r"(?i)\b(?:phone|mobile|tel)?\s*[:#-]?\s*(?:\+?61|0)[\s()-]?[2-478][\d\s()-]{7,12}\b"),
    "API Key": re.compile(r"\b(?:sk|pk|api|key|token)[_-]?[A-Za-z0-9]{14,}\b", re.I),
    "Bearer Token": re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.I),
    "Street Address": re.compile(
        r"\b\d{1,5}\s+[A-Za-z0-9 .'-]+\s+"
        r"(?:street|st|road|rd|avenue|ave|lane|ln|drive|dr|court|ct)\b",
        re.I,
    ),
    "Name": re.compile(r"(?i)\b(?:name|full name|legal name)\s*[:#-]?\s*[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3}\b"),
}


DOCUMENT_RULES = {
    "invoice": {
        "keywords": ["invoice", "tax invoice", "bill to", "total due", "payment terms", "gst"],
        "patterns": [r"\bINV[-#]?\d+\b", r"\binvoice\s*#?\s*[A-Z0-9-]+\b", r"\$\s*\d"],
        "suggestions": [
            "Check GST details before routing.",
            "Verify ABN and invoice number are ghosted before external processing.",
            "Keep original invoice in local_vault.",
        ],
    },
    "receipt": {
        "keywords": ["receipt", "paid", "eftpos", "thank you", "tax receipt"],
        "patterns": [r"\breceipt\s*#?\s*[A-Z0-9-]+\b", r"\bpaid\b"],
        "suggestions": [
            "Classify expense category locally.",
            "Ghost merchant identifiers if the receipt contains personal data.",
        ],
    },
    "tax_form": {
        "keywords": ["bas", "business activity statement", "ato", "tax return", "tax file number", "tfn"],
        "patterns": [
            r"\bBAS\b",
            r"\bTFN\s*[:#-]?\s*(?:\d[\s-]?){9}\b",
            r"\btax file number\s*[:#-]?\s*(?:\d[\s-]?){9}\b",
        ],
        "suggestions": [
            "Treat as restricted tax material.",
            "Never send TFN or unredacted tax form data externally.",
        ],
    },
    "client_form": {
        "keywords": ["client", "application", "registration", "intake", "new customer", "onboarding"],
        "patterns": [
            r"\bdate of birth\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
            r"\bABN\s*[:#-]?\s*(?:\d[\s-]?){11}\b",
            r"\bDOB\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
        ],
        "suggestions": [
            "Update client profile only after ghosting identifiers.",
            "Check consent and privacy basis before processing.",
        ],
    },
    "contract": {
        "keywords": ["agreement", "terms", "conditions", "parties", "signature", "effective date"],
        "patterns": [r"\beffective date\b", r"\bsignature\b", r"\bterm\b.*\bmonths\b"],
        "suggestions": [
            "Review parties, dates, and signatures.",
            "Keep signed original in local_vault.",
        ],
    },
    "id_document": {
        "keywords": ["passport", "driver licence", "drivers licence", "license", "medicare", "identification", "dob"],
        "patterns": [
            r"\bpassport\s*[:#-]?\s*(?=[A-Z0-9]{6,12}\b)(?=[A-Z0-9]*\d)[A-Z0-9]{6,12}\b",
            r"\bmedicare\s*[:#-]?\s*\d{4}[\s-]?\d{5}[\s-]?\d\b",
            r"\bdriver(?:s)? licence(?: number| no\.?| #)?\s*[:#-]?(?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14}\b",
            r"\bDOB\s*[:#-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b",
        ],
        "suggestions": [
            "Restricted PII document: store locally with limited access.",
            "Scribble out name, document numbers, DOB, TFN, ABN, and address before routing.",
        ],
    },
}


ENTITY_PATTERNS = {
    "invoice_number": [
        r"(?:invoice|inv#|invoice#)\s*[:\-]?\s*([A-Z0-9\-]+)",
        r"\b(INV[-#]?\d+)\b",
    ],
    "date": [
        r"(\d{1,2}[/\-\.]\d{1,2}[/\-\.]\d{2,4})",
        r"(?:dated?|date)\s*[:\-]?\s*(\d{1,2}\s+\w+\s+\d{4})",
    ],
    "amount": [
        r"(\$\s*\d+(?:,\d{3})*(?:\.\d{2})?)",
        r"(?:total|amount due)\s*[:\-]?\s*(\$?\s*\d+(?:\.\d{2})?)",
    ],
    "gst_amount": [r"(?:gst|tax)\s*[:\-]?\s*(\$?\s*\d+(?:\.\d{2})?)"],
    "name": [r"(?:name|full name|legal name)\s*[:\-]?\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,3})"],
    "abn": [r"(?:ABN)\s*[:\-]?\s*((?:\d[\s-]?){11})"],
    "tfn": [r"(?:TFN|tax file number)\s*[:\-]?\s*((?:\d[\s-]?){9})"],
    "email": [r"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})"],
    "phone": [r"(\+?61\s?\d{2,4}\s?\d{3,4}\s?\d{3,4})", r"(0\d[\d\s-]{7,10})"],
    "address": [r"(\d+\s+[A-Za-z\s]+(?:Street|St|Road|Rd|Avenue|Ave|Drive|Dr))"],
    "passport_number": [r"(?:passport)\s*[:\-]?\s*([A-Z0-9]{6,12})"],
    "driver_licence": [
        r"(?:driver(?:s)? licence(?: number| no\.?| #)?|licence no|license no)\s*[:\-]?\s*((?=[A-Z0-9-]{5,14}\b)(?=[A-Z0-9-]*\d)[A-Z0-9-]{5,14})"
    ],
    "medicare_number": [r"(?:medicare)\s*[:\-]?\s*(\d{4}[\s-]?\d{5}[\s-]?\d)"],
}


IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff"}


