import os
from google import genai
from tools import URLRuleChecker

class PhishingAgent:
    def __init__(self):
        self.client = genai.Client(api_key=os.environ["GOOGLE_API_KEY"])
        self.checker = URLRuleChecker()

    def run(self, url: str) -> dict:
        rule_result = self.checker.check(url)
        gemini_verdict = self._gemini_reasoning(url, rule_result)
        return self._combine(url, rule_result, gemini_verdict)

    def _gemini_reasoning(self, url: str, rule_result: dict) -> dict:
        prompt = f"""
        You are a cybersecurity expert analyzing URLs for phishing.

        URL: {url}

        Rule-based analysis found:
        - Risk Score: {rule_result['risk_score']} out of 10
        - Flags triggered: {rule_result['flags']}

        Based on this, give:
        1. verdict: PHISHING or LEGITIMATE
        2. confidence: 0-100
        3. reason: one clear sentence

        Reply in this exact format:
        VERDICT: <PHISHING or LEGITIMATE>
        CONFIDENCE: <number>
        REASON: <sentence>
        """
        response = self.client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )
        return self._parse_gemini(response.text)

    def _parse_gemini(self, text: str) -> dict:
        lines = text.strip().split("\n")
        result = {}
        for line in lines:
            if line.startswith("VERDICT:"):
                result["verdict"] = line.split(":", 1)[1].strip()
            elif line.startswith("CONFIDENCE:"):
                result["confidence"] = int(line.split(":", 1)[1].strip())
            elif line.startswith("REASON:"):
                result["reason"] = line.split(":", 1)[1].strip()
        return result

    def _combine(self, url, rule_result, gemini_verdict) -> dict:
        return {
            "url": url,
            "verdict": gemini_verdict.get("verdict", "UNKNOWN"),
            "confidence": gemini_verdict.get("confidence", 0),
            "reason": gemini_verdict.get("reason", ""),
            "risk_score": rule_result["risk_score"],
            "flags": rule_result["flags"]
        }
