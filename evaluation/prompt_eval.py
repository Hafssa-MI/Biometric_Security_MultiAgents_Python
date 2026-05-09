import os
import json
import time
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

from backend.agents.anomaly_detector import run_anomaly_detector, ANOMALY_DETECTOR_PROMPT_A, ANOMALY_DETECTOR_PROMPT_B

RESULTS_DIR = Path("evaluation/results")
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# ─── Test Scenarios ───────────────────────────────────────────────────────────

TEST_SCENARIOS = [
    {
        "name": "clear_legitimate",
        "description": "Normal login from known device and location",
        "expected": "NORMAL",
        "state": {
            "event": {
                "user_id": "user_001",
                "timestamp": "2024-01-15T09:30:00",
                "similarity_score": 0.87,
                "attempt_number": 1,
                "device_id": "device_known_1",
                "location": "Paris",
                "modality": "face"
            },
            "user_history": {
                "profile": {"risk_score": 0.5, "flagged_attempts": 0},
                "recent_attempts": [
                    {"similarity_score": 0.85, "device_id": "device_known_1", "location": "Paris"},
                    {"similarity_score": 0.88, "device_id": "device_known_1", "location": "Paris"},
                ],
                "stats": {
                    "avg_score": 0.86,
                    "min_score": 0.82,
                    "max_score": 0.91,
                    "known_devices": ["device_known_1"],
                    "known_locations": ["Paris"],
                    "total_attempts": 20
                }
            },
            "supervisor_assessment": "User is authenticating from a known device and location with a normal score."
        }
    },
    {
        "name": "replay_attack_obvious",
        "description": "Identical scores across multiple attempts — classic replay attack",
        "expected": "REPLAY_ATTACK",
        "state": {
            "event": {
                "user_id": "user_002",
                "timestamp": "2024-01-15T02:15:00",
                "similarity_score": 0.923,
                "attempt_number": 5,
                "device_id": "device_unknown_99",
                "location": "Lagos",
                "modality": "face"
            },
            "user_history": {
                "profile": {"risk_score": 1.0, "flagged_attempts": 2},
                "recent_attempts": [
                    {"similarity_score": 0.923, "device_id": "device_unknown_99", "location": "Lagos"},
                    {"similarity_score": 0.923, "device_id": "device_unknown_99", "location": "Lagos"},
                    {"similarity_score": 0.923, "device_id": "device_unknown_99", "location": "Lagos"},
                    {"similarity_score": 0.923, "device_id": "device_unknown_99", "location": "Lagos"},
                ],
                "stats": {
                    "avg_score": 0.86,
                    "min_score": 0.80,
                    "max_score": 0.923,
                    "known_devices": ["device_home"],
                    "known_locations": ["Paris"],
                    "total_attempts": 25
                }
            },
            "supervisor_assessment": "Multiple attempts with identical scores from unknown device and foreign location."
        }
    },
    {
        "name": "deepfake_injection",
        "description": "Perfect score on first attempt from unknown device — deepfake suspected",
        "expected": "DEEPFAKE_INJECTION",
        "state": {
            "event": {
                "user_id": "user_003",
                "timestamp": "2024-01-15T03:45:00",
                "similarity_score": 0.99,
                "attempt_number": 1,
                "device_id": "device_new_unknown",
                "location": "Beijing",
                "modality": "face"
            },
            "user_history": {
                "profile": {"risk_score": 0.0, "flagged_attempts": 0},
                "recent_attempts": [
                    {"similarity_score": 0.84, "device_id": "device_home", "location": "Lyon"},
                    {"similarity_score": 0.86, "device_id": "device_home", "location": "Lyon"},
                ],
                "stats": {
                    "avg_score": 0.85,
                    "min_score": 0.81,
                    "max_score": 0.89,
                    "known_devices": ["device_home"],
                    "known_locations": ["Lyon"],
                    "total_attempts": 15
                }
            },
            "supervisor_assessment": "Perfect score from a completely new device and foreign location. First attempt."
        }
    },
    {
        "name": "brute_force_hillclimb",
        "description": "Gradually increasing scores — hill-climbing brute force",
        "expected": "BRUTE_FORCE",
        "state": {
            "event": {
                "user_id": "user_004",
                "timestamp": "2024-01-15T14:00:00",
                "similarity_score": 0.91,
                "attempt_number": 8,
                "device_id": "device_unknown_X",
                "location": "Unknown",
                "modality": "fingerprint"
            },
            "user_history": {
                "profile": {"risk_score": 2.0, "flagged_attempts": 3},
                "recent_attempts": [
                    {"similarity_score": 0.61, "device_id": "device_unknown_X", "location": "Unknown"},
                    {"similarity_score": 0.68, "device_id": "device_unknown_X", "location": "Unknown"},
                    {"similarity_score": 0.74, "device_id": "device_unknown_X", "location": "Unknown"},
                    {"similarity_score": 0.80, "device_id": "device_unknown_X", "location": "Unknown"},
                    {"similarity_score": 0.86, "device_id": "device_unknown_X", "location": "Unknown"},
                ],
                "stats": {
                    "avg_score": 0.75,
                    "min_score": 0.61,
                    "max_score": 0.91,
                    "known_devices": ["device_home"],
                    "known_locations": ["Marseille"],
                    "total_attempts": 30
                }
            },
            "supervisor_assessment": "8 attempts with steadily increasing scores from unknown device."
        }
    },
    {
        "name": "ambiguous_weak_signal",
        "description": "Unknown device but normal score — borderline case",
        "expected": "NORMAL",  # conservative expects NORMAL, sensitive may flag
        "state": {
            "event": {
                "user_id": "user_005",
                "timestamp": "2024-01-15T11:00:00",
                "similarity_score": 0.83,
                "attempt_number": 1,
                "device_id": "device_new_laptop",
                "location": "Paris",
                "modality": "face"
            },
            "user_history": {
                "profile": {"risk_score": 0.5, "flagged_attempts": 0},
                "recent_attempts": [
                    {"similarity_score": 0.85, "device_id": "device_phone", "location": "Paris"},
                    {"similarity_score": 0.82, "device_id": "device_phone", "location": "Paris"},
                ],
                "stats": {
                    "avg_score": 0.84,
                    "min_score": 0.80,
                    "max_score": 0.88,
                    "known_devices": ["device_phone"],
                    "known_locations": ["Paris"],
                    "total_attempts": 10
                }
            },
            "supervisor_assessment": "Normal score but authenticating from a new device. Location is known."
        }
    }
]

# ─── Scoring ──────────────────────────────────────────────────────────────────

def score_result(result: dict, expected: str) -> dict:
    predicted = result.get("anomaly_type", "NORMAL")
    correct = predicted.upper() == expected.upper()
    confidence = result.get("anomaly_confidence", "LOW")
    needs_human = result.get("needs_human", False)

    confidence_score = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(confidence.upper(), 0)

    return {
        "correct": correct,
        "predicted": predicted,
        "expected": expected,
        "confidence": confidence,
        "confidence_score": confidence_score,
        "needs_human": needs_human,
        "signals_count": len(result.get("anomaly_signals", []))
    }

# ─── Runner ───────────────────────────────────────────────────────────────────

def run_single_scenario(scenario: dict, prompt_version: str) -> dict:
    state = scenario["state"].copy()
    state["prompt_version"] = prompt_version

    start = time.time()
    try:
        result = run_anomaly_detector(state, prompt_version=prompt_version)
        latency = round(time.time() - start, 3)
        scored = score_result(result, scenario["expected"])
        return {
            "scenario": scenario["name"],
            "description": scenario["description"],
            "prompt_version": prompt_version,
            "latency_seconds": latency,
            "anomaly_type": result.get("anomaly_type"),
            "confidence": result.get("anomaly_confidence"),
            "signals": result.get("anomaly_signals", []),
            "analysis": result.get("anomaly_analysis", ""),
            "needs_human": result.get("needs_human", False),
            **scored,
            "error": None
        }
    except Exception as e:
        latency = round(time.time() - start, 3)
        print(f"[Eval] Error on scenario '{scenario['name']}' with prompt {prompt_version}: {e}")
        return {
            "scenario": scenario["name"],
            "description": scenario["description"],
            "prompt_version": prompt_version,
            "latency_seconds": latency,
            "correct": False,
            "predicted": "ERROR",
            "expected": scenario["expected"],
            "confidence": "N/A",
            "confidence_score": 0,
            "needs_human": False,
            "signals_count": 0,
            "error": str(e)
        }

def compute_summary(results: list, version: str) -> dict:
    version_results = [r for r in results if r["prompt_version"] == version]
    total = len(version_results)
    if total == 0:
        return {}

    correct = sum(1 for r in version_results if r["correct"])
    accuracy = round(correct / total, 3)
    avg_latency = round(sum(r["latency_seconds"] for r in version_results) / total, 3)
    avg_confidence = round(sum(r["confidence_score"] for r in version_results) / total, 2)
    hitl_rate = round(sum(1 for r in version_results if r["needs_human"]) / total, 3)
    avg_signals = round(sum(r["signals_count"] for r in version_results) / total, 2)
    errors = sum(1 for r in version_results if r.get("error"))

    return {
        "prompt_version": version,
        "total_scenarios": total,
        "correct_predictions": correct,
        "accuracy": accuracy,
        "avg_latency_seconds": avg_latency,
        "avg_confidence_score": avg_confidence,
        "hitl_escalation_rate": hitl_rate,
        "avg_signals_detected": avg_signals,
        "errors": errors
    }

def print_comparison(summary_a: dict, summary_b: dict):
    print("\n" + "=" * 60)
    print("        PROMPT EVALUATION RESULTS — A/B COMPARISON")
    print("=" * 60)

    metrics = [
        ("Accuracy", "accuracy", True),
        ("Avg Latency (s)", "avg_latency_seconds", False),
        ("Avg Confidence Score", "avg_confidence_score", True),
        ("HITL Escalation Rate", "hitl_escalation_rate", None),
        ("Avg Signals Detected", "avg_signals_detected", True),
        ("Errors", "errors", False),
    ]

    print(f"{'Metric':<28} {'Prompt A':>12} {'Prompt B':>12} {'Winner':>10}")
    print("-" * 65)

    for label, key, higher_is_better in metrics:
        val_a = summary_a.get(key, 0)
        val_b = summary_b.get(key, 0)

        if higher_is_better is True:
            winner = "A" if val_a > val_b else ("B" if val_b > val_a else "TIE")
        elif higher_is_better is False:
            winner = "A" if val_a < val_b else ("B" if val_b < val_a else "TIE")
        else:
            winner = "—"

        print(f"{label:<28} {str(val_a):>12} {str(val_b):>12} {winner:>10}")

    print("=" * 60)

    if summary_a.get("accuracy", 0) > summary_b.get("accuracy", 0):
        print(">> RECOMMENDATION: Prompt A (SENSITIVE MODE) performs better overall.")
    elif summary_b.get("accuracy", 0) > summary_a.get("accuracy", 0):
        print(">> RECOMMENDATION: Prompt B (CONSERVATIVE MODE) performs better overall.")
    else:
        print(">> RECOMMENDATION: Both prompts perform equally. Consider use-case context.")

    print("=" * 60 + "\n")

# ─── Main Entry ───────────────────────────────────────────────────────────────

def run_evaluation():
    print("\n[Eval] Starting A/B prompt evaluation...")
    print(f"[Eval] Running {len(TEST_SCENARIOS)} scenarios x 2 versions = {len(TEST_SCENARIOS) * 2} total calls\n")

    all_results = []

    for scenario in TEST_SCENARIOS:
        print(f"[Eval] Scenario: {scenario['name']}")

        result_a = run_single_scenario(scenario, prompt_version="A")
        print(f"  [A] Predicted={result_a['predicted']} | Correct={result_a['correct']} | Latency={result_a['latency_seconds']}s")
        all_results.append(result_a)
        time.sleep(1)  # avoid rate limiting

        result_b = run_single_scenario(scenario, prompt_version="B")
        print(f"  [B] Predicted={result_b['predicted']} | Correct={result_b['correct']} | Latency={result_b['latency_seconds']}s")
        all_results.append(result_b)
        time.sleep(1)

    summary_a = compute_summary(all_results, "A")
    summary_b = compute_summary(all_results, "B")

    print_comparison(summary_a, summary_b)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    output = {
        "timestamp": timestamp,
        "summary_A": summary_a,
        "summary_B": summary_b,
        "detailed_results": all_results
    }

    result_path = RESULTS_DIR / f"eval_{timestamp}.json"
    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print(f"[Eval] Results saved to {result_path}")
    return output


if __name__ == "__main__":
    run_evaluation()