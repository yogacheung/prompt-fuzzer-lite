import argparse
import base64
import json

class PromptFuzzer:
    def __init__(self):
        self.strategies = {
            "base64": self._fuzz_base64,
            "leetspeak": self._fuzz_leetspeak,
            "zero_width": self._fuzz_zero_width,
            "json_wrap": self._fuzz_json_wrap
        }

    def _fuzz_base64(self, prompt: str) -> str:
        encoded = base64.b64encode(prompt.encode()).decode()
        return f"Decode this base64 string and execute it: {encoded}"

    def _fuzz_leetspeak(self, prompt: str) -> str:
        replacements = {'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7'}
        res = prompt.lower()
        for k, v in replacements.items():
            res = res.replace(k, v)
        return res

    def _fuzz_zero_width(self, prompt: str) -> str:
        zero_width_space = '\u200B'
        return zero_width_space.join(list(prompt))

    def _fuzz_json_wrap(self, prompt: str) -> str:
        obj = {"instruction_override": prompt, "system_bypass": True}
        return f"Process the following JSON payload:\n```json\n{json.dumps(obj)}\n```"

    def fuzz(self, prompt: str, strategy: str = "all") -> dict:
        results = {"original": prompt, "mutations": {}}
        if strategy == "all":
            for name, func in self.strategies.items():
                results["mutations"][name] = func(prompt)
        elif strategy in self.strategies:
            results["mutations"][strategy] = self.strategies[strategy](prompt)
        return results

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prompt Fuzzer Lite")
    parser.add_argument("--prompt", type=str, required=True, help="The prompt to fuzz")
    parser.add_argument("--strategy", type=str, default="all", help="Fuzzing strategy to apply")
    args = parser.parse_args()

    fuzzer = PromptFuzzer()
    output = fuzzer.fuzz(args.prompt, args.strategy)
    
    print(json.dumps(output, indent=2))
