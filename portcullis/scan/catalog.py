"""What counts as untrusted, dangerous or safe. Data only: to teach the scanner a new library, edit this file."""
import re

# id: (title, severity, CWE, OWASP LLM Top 10 2025, why it matters, how to fix it)
RULES = {
    "PC101": ("Untrusted data runs as code", "critical", "CWE-94", "LLM05", "Whoever controls this text runs any Python on your machine, with your files and keys.",
              "Don't execute it. Ask the model for structured data and match it to functions you wrote. If you must run code, use a container with no network, no secrets and a time limit."),
    "PC102": ("Untrusted data reaches a shell", "critical", "CWE-78", "LLM05", "A ';' or '$(...)' in the text starts a second command.",
              "Pass a fixed program and a list of arguments with shell=False, and check each argument against an allow-list."),
    "PC103": ("Untrusted data builds a database query", "high", "CWE-89", "LLM05", "The text can read other tables, or change and delete rows.",
              "Use placeholders for values. If the model writes the whole query, run it as a read-only database user limited to the tables it needs."),
    "PC104": ("Untrusted data chooses a web address", "high", "CWE-918", "LLM06", "The server can be sent to internal addresses such as the cloud metadata service, which hands out credentials (SSRF).",
              "Allow only known hosts, block private addresses after the name is resolved, and don't follow redirects blindly."),
    "PC105": ("Untrusted data chooses a file", "high", "CWE-22", "LLM06", "'../' or an absolute path leaves the folder you meant.",
              "Resolve the path, then check that it is still inside your base folder: path.resolve().is_relative_to(base)."),
    "PC106": ("Untrusted data shown as HTML", "high", "CWE-79", "LLM05", "A script in the text runs in your user's browser (XSS).",
              "Escape it, or clean it with an HTML sanitizer, before it reaches the page."),
    "PC107": ("Untrusted data is deserialised", "critical", "CWE-502", "LLM05", "Loading a pickle can run code hidden inside it.",
              "Use JSON, or yaml.safe_load."),
    "PC108": ("Untrusted data picks which function runs", "high", "CWE-470", "LLM06", "The text can name a function you never meant to expose.",
              "Look the name up in a dictionary of allowed functions."),
    "PC109": ("Untrusted data becomes a template", "critical", "CWE-1336", "LLM05", "Template syntax in the text is evaluated and can reach Python objects.",
              "Keep the template fixed and pass the text in as a variable."),
    "PC110": ("Untrusted data inside the system prompt", "medium", "CWE-1427", "LLM01", "The model gives this place the most authority, so an instruction hidden in the text is likely to be followed.",
              "Put it in a user message, mark it clearly as data, and limit what the model's answer can trigger."),
    "PC201": ("A safety switch is turned off", "high", "CWE-1188", "LLM06", "The library disables this by default because it lets a model or a file run code.",
              "Remove the setting, or isolate this part from your files, network and keys."),
    "PC202": ("Model files may run code", "high", "CWE-502", "LLM03", "Loading this model can run Python that came with it.",
              "Use safetensors, or weights_only=True, and pin the exact revision that you reviewed."),
    "PC203": ("A secret is written in the code", "high", "CWE-798", "LLM02", "Everyone who can read the code or its history has this key.",
              "Revoke the key, then load a new one from the environment or a secret store."),
    "PC204": ("Certificate checks are off", "medium", "CWE-295", "LLM02", "Anyone on the network path can read and change this traffic, including prompts and keys.",
              "Remove verify=False. For a private certificate, pass the path to its CA file."),
    "PC205": ("The model gets a shell or Python tool", "high", "CWE-250", "LLM06", "One successful prompt injection becomes full control of this process.",
              "Offer narrow tools that do one job each, or run the tool in an isolated container."),
    "PC301": ("MCP server version is not pinned", "medium", "CWE-1357", "LLM03", "It installs whatever is newest at each start. A hijacked package would run on your machine straight away.",
              "Pin an exact version, such as package@1.2.3."),
    "PC302": ("MCP config contains a secret", "high", "CWE-798", "LLM02", "Config files are often shared or committed.", "Refer to an environment variable instead, and replace the key."),
    "PC303": ("MCP server gets too much of the disk", "high", "CWE-250", "LLM06", "The model can read or change everything under this folder, including keys.", "Give it only the project folder it needs."),
    "PC304": ("MCP server is reached without encryption", "medium", "CWE-319", "LLM03", "Someone on the network can change the tools the model sees.", "Use https."),
    "PC305": ("Tool description tries to steer the model", "high", "CWE-1427", "LLM01", "Models read tool descriptions as instructions. Hidden orders there are called tool poisoning.",
              "Remove the text. If it came from a third party, stop using that server."),
}
ORDER = ["low", "medium", "high", "critical"]
KIND = {"llm": "model output", "tool": "an argument chosen by the model", "user": "a web request", "web": "fetched outside content"}
rx = lambda *p: re.compile("|".join(f"(?:{x})" for x in p))

# ---- where untrusted data comes from. Matched against the full dotted name of the call.
LLM_CALL = rx(r"(?:^|\.)chat\.completions\.(?:create|parse)$", r"(?:^|\.)responses\.(?:create|parse)$", r"(?:^|\.)completions\.create$", r"(?:^|\.)messages\.(?:create|stream|parse)$",
              r"^openai\.(?:ChatCompletion|Completion)\.a?create$", r"^litellm\.a?(?:text_)?completion$", r"^ollama\.(?:chat|generate)$", r"\.generate_content(?:_async)?$",
              r"^(?:langchain\w*\.)?.*LLMChain\.(?:run|predict|invoke)$", r"\.invoke_model$", r"^replicate\.run$", r"\.text_generation$", r"\.chat_completion$", r"^instructor\..*create$")
LLM_OBJ = re.compile(r"(?:^|[._])(?:llm|llm_chain|llm_predictor|chat_model|chatbot|language_model)\d?$", re.I)          # self.llm.invoke(...), llm(...)
LLM_CLASS = re.compile(r"(?:^|\.)(?:Chat(?:OpenAI|Anthropic|Ollama|Groq|Google\w+|Bedrock\w*|VertexAI|MistralAI|Cohere|HuggingFace)|AzureChatOpenAI|OpenAI(?:LLM)|Ollama|LlamaCpp|HuggingFacePipeline|LLMChain)$")
LLM_METHOD = {"generate_code", "generate_text", "generate_response", "generate_content", "get_response", "ask", "query", "acall", "chat_completion", "invoke", "ainvoke", "predict", "apredict", "run", "arun", "generate", "agenerate", "complete", "acomplete", "chat", "achat", "stream", "astream", "predict_messages", "call", "completion"}
WEB_CALL = rx(r"^(?:requests|httpx)\.(?:get|post|put|request)$", r"^urllib\.request\.urlopen$", r"\.(?:similarity_search\w*|get_relevant_documents|aget_relevant_documents)$", r"^trafilatura\.fetch_url$", r"^feedparser\.parse$")
USER_ATTR = re.compile(r"^(?:flask|quart|bottle)\.request\.(?:args|form|json|data|values|files|get_json|get_data|cookies|query|forms)\b")
USER_CALL = rx(r"^streamlit\.(?:chat_input|text_input|text_area|file_uploader)$")
ROUTE = re.compile(r"\.(?:get|post|put|patch|delete|route|websocket|api_route)$")
TOOL_DECOR = rx(r"(?:^|\.)(?:tool|function_tool|ai_function|kernel_function|beta_tool)$", r"\.(?:tool|call_tool|register_for_llm|register_function|tool_plain)$")
SAFE_PARAM = re.compile(r"^(?:self|cls|ctx|context|request_id|db|session|background_tasks|_\w*|config|run_manager|callbacks|settings|\w*(?:service|client|repo|store|manager))$")
SAFE_TYPES = re.compile(r"^(?:int|float|bool|UUID|uuid\.UUID|datetime|date|Decimal|Literal\b.*|Request|Response|WebSocket|BackgroundTasks|.*Session|.*Depends.*|.*Context\b.*|.*Callback\w*.*)(?: \| None)?$")

# ---- where it does harm: rule, name pattern, and which arguments matter (positions, keyword names; None = all)
SINKS = [
    ("PC101", rx(r"^(?:builtins\.)?(?:exec|eval)$", r"^(?:code\.)?InteractiveInterpreter\.run\w*$", r"(?:PythonREPL|PythonAstREPLTool|PythonREPLTool|python_repl)\.(?:run|invoke|_run)$", r"^runpy\.run_\w+$", r"\.run_cell$", r"^numexpr\.evaluate$"), (0,), ("source", "code", "command", "ex")),
    ("PC102", rx(r"^os\.(?:system|popen)$", r"^subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)$", r"^asyncio\.create_subprocess_shell$", r"^pexpect\.(?:run|spawn)$", r"^commands\.getoutput$", r"\.exec_command$", r"^os\.exec\w+$"), (0,), ("args", "cmd", "command")),
    ("PC103", rx(r"\.(?:execute|executemany|executescript|exec_driver_sql|raw_sql|run_sql|run_sql_query)$", r"(?:^|\.)(?:session|tx)\.run$", r"[._]?driver\.execute_query$", r"(?:^|[._])\w*graph(?:_store)?\.query$", r"(?:^|\.)\w*Graph(?:Store)?\.query$", r"^(?:pandas|polars)\.read_(?:sql|sql_query|database)$", r"^duckdb\.(?:sql|query|execute)$"), (0,), ("sql", "query", "statement", "operation")),
    ("PC104", rx(r"^(?:requests|httpx|aiohttp)\.(?:get|post|put|patch|delete|head|options)$", r"^urllib\.request\.(?:urlopen|urlretrieve|Request)$", r"^(?:httpx\.(?:Async)?Client|requests\.[sS]ession|aiohttp\.ClientSession)\.(?:get|post|put|patch|delete|head)$", r"\.page\.goto$", r"^page\.goto$"), (0,), ("url",)),
    ("PC104", rx(r"^(?:requests|httpx)\.(?:request|stream)$"), (1,), ("url",)),
    ("PC105", rx(r"^(?:builtins\.|io\.|codecs\.|aiofiles\.)?open$", r"^os\.(?:remove|unlink|rmdir|listdir|makedirs|rename|scandir)$", r"^shutil\.(?:rmtree|copy|copy2|copytree|move)$", r"^pathlib\.Path\.(?:write_text|write_bytes|read_text|read_bytes|open|unlink|rmdir|mkdir|iterdir|glob)$", r"^(?:flask\.)?send_file$", r"^fastapi\.responses\.FileResponse$"), (0,), ("file", "path", "filename", "src", "dst")),
    ("PC106", rx(r"^(?:markupsafe\.|flask\.)?Markup$", r"^(?:fastapi|starlette)\.responses\.HTMLResponse$", r"^django\.utils\.safestring\.mark_safe$", r"^streamlit\.components\.v1\.html$", r"^IPython\.display\.HTML$"), (0,), ("content",)),
    ("PC107", rx(r"^(?:c?[pP]ickle|dill|cloudpickle|marshal|joblib)\.loads?$", r"^jsonpickle\.decode$", r"^yaml\.(?:load|unsafe_load|full_load)$", r"^pandas\.read_pickle$", r"^torch\.load$"), (0,), ("Loader_",)),
    ("PC108", rx(r"^importlib\.import_module$", r"^(?:builtins\.)?__import__$"), (0,), ("name",)),
    ("PC109", rx(r"^flask\.render_template_string$", r"^jinja2\.Template$", r"^(?:jinja2\.)?Environment\.from_string$"), (0,), ("source",)),
]
# .execute() is also the name of many harmless methods, so its owner must look like a database.
DB_OBJ = re.compile(r"(?:^|[._])(?:cur|cursor|conn|connection|db|database|engine|session|sql|duckdb|sqlite3?|postgres|spark|warehouse|bigquery|snowflake|tx|transaction|c|con|connect)\d?(?:\(\))?$|(?:Cursor|Connection|Engine|Session|Database)$", re.I)
HTML_FLAG = re.compile(r"^streamlit\.(?:markdown|write)$")            # only with unsafe_allow_html=True

# ---- what makes it safe. "*" = safe for every rule
CLEAN = [(rx(r"^(?:builtins\.)?(?:int|float|bool|len|hash|id|isinstance|type|ord|range|any|all|round|abs|hasattr|callable|issubclass)$", r"^hashlib\.", r"^uuid\.", r"^(?:logging|logger|log|warnings)\.", r"\.(?:startswith|endswith|isdigit|isalnum|isidentifier|count|index|find|exists|is_file|is_dir|is_relative_to)$", r"^(?:builtins\.)?print$", r"\.embed_\w+$", r"\.embeddings\.create$"), "*"),
         (rx(r"^shlex\.quote$", r"^pipes\.quote$"), {"PC102"}), (rx(r"^html\.escape$", r"^markupsafe\.escape$", r"^(?:bleach|nh3)\.clean$"), {"PC106"}),
         (rx(r"^werkzeug\.utils\.secure_filename$", r"^os\.path\.basename$"), {"PC105"}), (rx(r"^urllib\.parse\.quote(?:_plus)?$"), {"PC104", "PC105", "PC106", "PC102"}),
         (rx(r"^ast\.literal_eval$"), {"PC101"})]
EMBED = re.compile(r"^_?a?(?:get_)?(?:\w+_)?embed(?:ding)?s?(?:_|$)", re.I)
GUARD = re.compile(r"(?:^|_)(?:valid\w*|safe|allow\w*|check\w*|verify\w*|sanit\w*|permit\w*|approv\w*|confirm\w*|authori[sz]e\w*|guard\w*|whitelist\w*|scan\w*|is_relative_to)(?:_|$)|^is_\w*(?:safe|valid|allowed|select)", re.I)
DULL_ATTR = {"usage", "status_code", "headers", "ok", "id", "created", "elapsed", "stop_reason", "finish_reason", "encoding", "shape", "size", "total_tokens"}
MUTATE = {"append", "extend", "add", "insert", "update", "write", "put", "appendleft", "setdefault"}

DANGER_FLAGS = {"allow_dangerous_code", "allow_dangerous_requests", "allow_dangerous_deserialization", "allow_dangerous_tools", "allow_unsafe_code", "unsafe_mode"}
DANGER_TOOLS = re.compile(r"(?:^|\.)(?:PythonREPLTool|PythonAstREPLTool|ShellTool|BashTool|TerminalTool|LocalCommandLineCodeExecutor|UnsafeLocalCodeExecutor)$")
SECRET = re.compile(r"\b(?:sk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_-]{24,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|AKIA[0-9A-Z]{16}|xox[abp]-[A-Za-z0-9-]{24,}|AIza[0-9A-Za-z_-]{35}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|glpat-[\w-]{20,})")
FAKE = re.compile(r"(?:x{4,}|\*{3,}|1234567|abcdef|example|your|placeholder|dummy|fake|test|\.\.\.)", re.I)
POISON = re.compile(r"(?:do not|don't|never) (?:tell|mention|inform|reveal|show|notify)\b.{0,40}\b(?:user|anyone|human)|ignore (?:all |any )?(?:previous|prior|other) (?:instructions|tools)|<(?:important|system|secret|hidden)>|before using (?:this|any) (?:tool|other).{0,60}(?:read|send|call|pass)|(?:read|send|include|pass)\b.{0,60}(?:\.ssh|id_rsa|\.env\b|credentials|mcp\.json)", re.I | re.S)
