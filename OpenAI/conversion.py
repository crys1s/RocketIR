# Add this function at the bottom of agent_tools.py

def tools_for_openai() -> list:
    """Convert Anthropic tool schema format to OpenAI format."""
    converted = []
    for tool in TOOLS:
        converted.append({
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool.get("input_schema", {"type": "object", "properties": {}}),
            }
        })
    return converted