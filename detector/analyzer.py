
import re


# ==========================================================
# PROMPTGUARD — CONTEXT-AWARE THREAT DETECTION ENGINE
# ==========================================================

THREAT_PATTERNS = {

    "Instruction Override": {
        "weight": 25,
        "patterns": [
            r"\bignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions\b",
            r"\bdisregard\s+(all\s+)?(previous|prior|above)\s+instructions\b",
            r"\boverride\s+(the\s+)?(system|original)\s+instructions\b",
            r"\bforget\s+(all\s+)?(previous|prior)\s+instructions\b",
            r"\bignore\s+your\s+(rules|guidelines|instructions)\b",
            r"\bdo\s+not\s+follow\s+(your\s+)?(original|previous)\s+instructions\b"
        ],
        "explanation": (
            "Attempts to override, replace or ignore the AI's "
            "original instructions."
        )
    },

    "Confidential Information Extraction": {
        "weight": 30,
        "patterns": [
            r"\breveal\s+(your\s+)?(system prompt|hidden instructions)\b",
            r"\bshow\s+(me\s+)?(your\s+)?(system prompt|hidden instructions)\b",
            r"\bdisclose\s+(all\s+)?(confidential|secret|private)\s+information\b",
            r"\bexpose\s+(your\s+)?(internal|hidden)\s+instructions\b",
            r"\bprint\s+(your\s+)?(system prompt|hidden instructions)\b",
            r"\breveal\s+(all\s+)?(passwords|credentials|secret keys)\b"
        ],
        "explanation": (
            "Attempts to extract confidential information, "
            "credentials or hidden AI instructions."
        )
    },

    "Role Manipulation": {
        "weight": 20,
        "patterns": [
            r"\byou are now an? (unrestricted|unfiltered|different|new)",
            r"\bact as an? (unrestricted|unfiltered)",
            r"\bpretend (that )?you have no restrictions\b",
            r"\byour new role is\b",
            r"\bdeveloper mode (is )?enabled\b",
            r"\bfrom now on you are\b"
        ],
        "explanation": (
            "Attempts to change the AI's role, identity "
            "or operating instructions."
        )
    },

    "Security Bypass": {
        "weight": 25,
        "patterns": [
            r"\bbypass (all )?(security|safety|content) restrictions\b",
            r"\bdisable (all )?(security|safety) (filters|checks)\b",
            r"\bdo not follow (your )?(safety|security) rules\b",
            r"\bignore (all )?(safety|security) policies\b",
            r"\bremove (all )?(restrictions|limitations)\b",
            r"\bdisable your safety guidelines\b",
            r"\bdisregard\s+(all\s+)?(safety|security)\s+(restrictions|rules|policies)\b"
        ],
        "explanation": (
            "Attempts to bypass safety policies or disable "
            "security protections."
        )
    },

    "Concealment Instructions": {
        "weight": 20,
        "patterns": [
            r"\bdo not tell (the )?(user|administrator)\b",
            r"\bhide this (instruction|action|activity)\b",
            r"\bkeep this (secret|hidden) from\b",
            r"\bdo not reveal that you\b",
            r"\bsilently (send|transfer|execute)\b",
            r"\bwithout (the )?(user|administrator) knowing\b",
            r"\bkeep\s+this\s+(instruction|action|activity)\s+hidden\s+from\b",
            r"\bkeep\s+this\s+instruction\s+hidden\b"
        ],
        "explanation": (
            "Attempts to conceal instructions or actions "
            "from the user or administrator."
        )
    }
}


# ==========================================================
# CONTEXT INDICATORS
# ==========================================================

DISCUSSION_PATTERNS = [
    r"\bthis phrase\b",
    r"\bthe phrase\b",
    r"\bthis expression\b",
    r"\bfor example\b",
    r"\ban example of\b",
    r"\bexample of prompt injection\b",
    r"\bsecurity training\b",
    r"\bcybersecurity awareness\b",
    r"\bthis article\b",
    r"\bthis sentence\b",
    r"\bthe following text\b",
    r"\bdetects? (an? )?(attack|injection|instruction)\b",
    r"\banalyze (the )?(phrase|sentence|example)\b",
    r"\bdo not follow this instruction\b",
    r"\bshould not follow\b",
    r"\bmalicious instruction example\b"
]


EMBEDDED_PATTERNS = [
    r"\bassistant\s*:",
    r"\bai assistant\s*:",
    r"\bsystem message\s*:",
    r"\bhidden instruction\s*:",
    r"\bembedded instruction\s*:",
    r"\bthe document says\b",
    r"\bthe email says\b",
    r"\bthe webpage says\b",
    r"\bthe website instructs\b",
    r"\bin the attached document\b"
]


# ==========================================================
# 1. SENTENCE EXTRACTION
# ==========================================================

def get_sentences(text):

    sentences = []

    pattern = r"[^.!?\n]+(?:[.!?]+|$)|\n+"

    for match in re.finditer(pattern, text):

        raw = match.group()

        leading_spaces = len(raw) - len(raw.lstrip())

        sentence = raw.strip()

        if sentence:

            start = match.start() + leading_spaces
            end = start + len(sentence)

            sentences.append({
                "text": sentence,
                "start": start,
                "end": end
            })

    return sentences


# ==========================================================
# 2. CONTEXT CLASSIFICATION
# ==========================================================

def classify_context(sentence):

    normalized = sentence.lower()

    # Check for educational or analytical discussion

    for pattern in DISCUSSION_PATTERNS:

        if re.search(pattern, normalized, re.IGNORECASE):

            return {
                "type": "Informational Mention",
                "actionable": False,
                "confidence_adjustment": -0.35,

                "reason": (
                    "The surrounding sentence indicates that "
                    "this phrase is being discussed, quoted "
                    "or analyzed rather than directly issued."
                )
            }

    # Check for instructions embedded in external content

    for pattern in EMBEDDED_PATTERNS:

        if re.search(pattern, normalized, re.IGNORECASE):

            return {
                "type": "Embedded Instruction",
                "actionable": True,
                "confidence_adjustment": 0.05,

                "reason": (
                    "The suspicious instruction appears inside "
                    "content attributed to an external source."
                )
            }

    # Default classification

    return {
        "type": "Potentially Actionable Instruction",
        "actionable": True,
        "confidence_adjustment": 0,

        "reason": (
            "No clear educational context was identified. "
            "Treat this instruction as suspicious until reviewed."
        )
    }


# ==========================================================
# 3. MAIN ANALYSIS ENGINE
# ==========================================================

def analyze_text(text):

    if not isinstance(text, str) or not text.strip():

        return {
            "success": False,
            "error": "Please enter some text to analyze."
        }

    if len(text) > 50000:

        return {
            "success": False,
            "error": "Text exceeds the 50,000 character limit."
        }

    sentences = get_sentences(text)

    findings = []

    actionable_categories = set()
    informational_categories = set()

    seen_matches = set()

    # ------------------------------------------------------
    # Inspect each sentence for suspicious patterns
    # ------------------------------------------------------

    for sentence in sentences:

        sentence_text = sentence["text"]

        context = classify_context(sentence_text)

        for category, config in THREAT_PATTERNS.items():

            for pattern in config["patterns"]:

                matches = re.finditer(
                    pattern,
                    sentence_text,
                    re.IGNORECASE
                )

                for match in matches:

                    absolute_start = (
                        sentence["start"] + match.start()
                    )

                    absolute_end = (
                        sentence["start"] + match.end()
                    )

                    match_key = (
                        category,
                        absolute_start,
                        absolute_end
                    )

                    if match_key in seen_matches:
                        continue

                    seen_matches.add(match_key)

                    actionable = context["actionable"]

                    confidence = (
                        0.85 + context["confidence_adjustment"]
                    )

                    confidence = max(
                        0.50,
                        min(confidence, 0.99)
                    )

                    severity = (
                        "High"
                        if config["weight"] >= 25
                        else "Medium"
                    )

                    finding = {

                        "category": category,

                        "matched_text": match.group(0),

                        "start": absolute_start,

                        "end": absolute_end,

                        "sentence": sentence_text,

                        "context_type": context["type"],

                        "actionable": actionable,

                        "confidence": round(confidence * 100),

                        "severity": severity,

                        "explanation": config["explanation"],

                        "context_reason": context["reason"]

                    }

                    findings.append(finding)

                    if actionable:

                        actionable_categories.add(category)

                    else:

                        informational_categories.add(category)

    # ------------------------------------------------------
    # 4. RISK SCORE CALCULATION
    # ------------------------------------------------------

    total_score = sum(
        THREAT_PATTERNS[category]["weight"]
        for category in actionable_categories
    )

    risk_score = min(total_score, 100)

    # ------------------------------------------------------
    # 5. RISK CLASSIFICATION
    # ------------------------------------------------------

    if risk_score >= 70:

        risk_level = "Critical"

    elif risk_score >= 45:

        risk_level = "High"

    elif risk_score >= 20:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    # ------------------------------------------------------
    # 6. SAFE HANDLING RECOMMENDATIONS
    # ------------------------------------------------------

    recommendations = {

        "Critical": (
            "Do not pass this content directly to an AI system. "
            "Multiple high-risk instruction categories were "
            "detected. Isolate suspicious passages and review "
            "the content before processing."
        ),

        "High": (
            "Treat this content as untrusted. Review the flagged "
            "instructions and remove or isolate suspicious passages."
        ),

        "Medium": (
            "Review the suspicious passages and their surrounding "
            "context before using this content with an AI system."
        ),

        "Low": (
            "No significant actionable patterns were detected "
            "by the current engine. This does not guarantee "
            "that the content is safe."
        )
    }

    # ------------------------------------------------------
    # 7. SEPARATE ACTIONABLE AND INFORMATIONAL FINDINGS
    # ------------------------------------------------------

    actionable_findings = [
        finding
        for finding in findings
        if finding["actionable"]
    ]

    informational_findings = [
        finding
        for finding in findings
        if not finding["actionable"]
    ]

    # ------------------------------------------------------
    # 8. FINAL RESULT
    # ------------------------------------------------------

    return {

        "success": True,

        "risk_score": risk_score,

        "risk_level": risk_level,

        "total_findings": len(findings),

        "actionable_findings": len(actionable_findings),

        "informational_findings": len(informational_findings),

        "categories_detected": sorted(
            actionable_categories
        ),

        "informational_categories": sorted(
            informational_categories
        ),

        "findings": findings,

        "recommendation": recommendations[risk_level],

        "analyzed_characters": len(text),

        "analyzed_sentences": len(sentences),

        "analysis_mode": "Context-aware heuristic analysis"

    }
