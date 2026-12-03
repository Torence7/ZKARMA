"""Run one or all constrained malicious-agent experiments against local participants."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .collusion import MAX_TURNS_PER_AGENT, run_collusion, write_collusion_result
from .composite import MAX_STEPS, run_composite, write_composite_result
from .runtime import DeepSeekPlanner, SPECS, run_all, run_attack, write_results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run targeted ZKARMA malicious-agent experiments")
    parser.add_argument("attack", choices=[*SPECS, "all", "composite", "collusion"])
    parser.add_argument("--model", default=os.environ.get("DEEPSEEK_MODEL", "deepseek-flash"))
    parser.add_argument("--max-steps", type=int, default=MAX_STEPS,
                        help=f"Maximum DeepSeek tool calls for composite mode, default {MAX_STEPS}")
    parser.add_argument("--max-turns", type=int, default=MAX_TURNS_PER_AGENT,
                        help=f"Maximum tool calls per agent for collusion mode, default {MAX_TURNS_PER_AGENT}")
    parser.add_argument("--results", type=Path, help="Write the JSON report to this path")
    args = parser.parse_args()
    if args.attack == "composite":
        result = run_composite(os.environ.get("DEEPSEEK_API_KEY", ""), model=args.model,
                               max_steps=args.max_steps)
        if args.results:
            write_composite_result(args.results, result)
        print(json.dumps(result.as_dict(), indent=2))
        return
    if args.attack == "collusion":
        result = run_collusion(os.environ.get("DEEPSEEK_API_KEY", ""), model=args.model,
                               max_turns=args.max_turns)
        if args.results:
            write_collusion_result(args.results, result)
        print(json.dumps(result.as_dict(), indent=2))
        return
    planner = DeepSeekPlanner(os.environ.get("DEEPSEEK_API_KEY", ""), args.model)
    results = run_all(planner) if args.attack == "all" else [run_attack(args.attack, planner)]
    if args.results:
        write_results(args.results, planner.provider, results)
    print(json.dumps([result.as_dict() for result in results], indent=2))


if __name__ == "__main__":
    main()
