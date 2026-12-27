# 🔍 Coding Assistant
 
An AI-assisted debugging tool that investigates an issue across **separate frontend and backend repositories** and writes an evidence-based root cause report.
 
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-Groq-F55036)
![Status](https://img.shields.io/badge/status-work%20in%20progress-yellow)
 
---
 
## ✨ Features
 
- **Two-repo investigation:** looks at frontend and backend together.
- **Repository scanning:** detects languages and frameworks, and ranks source files.
- **Code search:** uses ripgrep when available, with a Python fallback.
- **Bounded file access:** reads stay inside the repository, with a 1 MB limit per file.
- **Evidence-based reports:** asks for file paths, line numbers and a confidence level.
 
## ⚙️ How it works
 
```mermaid
flowchart LR
    A[Issue] --> B[Extract search terms]
    B --> C[Scan and search both repos]
    C --> D[Read relevant files]
    D --> E[Compact evidence]
    E --> F[Groq LLM]
    F --> G[Root cause report]
```
 
The current version makes **one LLM call** per issue.
 
## 📁 Project structure
 
```text
codingAssistant/
├── backend/
│   ├── app/
│   │   ├── agent/          # Investigation pipeline and prompts
│   │   ├── repository/     # Repository scanner
│   │   ├── services/       # LLM client
│   │   ├── tools/          # Code search and file reading
│   │   └── main.py         # Application entry point
│   └── requirements.txt
└── frontend/
```
 
## 🚀 Getting started
 
```bash
git clone https://github.com/Barundeepsingh/codingAssistant.git
cd codingAssistant/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
 
Create `backend/.env`:
 
```env
LLM_PROVIDER=groq
GROQ_API_KEY=your_key_here
GROQ_MODEL=openai/gpt-oss-120b
```
 
### Run
 
<!-- TODO: add the command that starts app/main.py -->
 
## 📝 Issue fields
 
| Field | Purpose |
|---|---|
| `title` | Short summary |
| `description` | What is going wrong |
| `actual_behavior` | What happens now |
| `expected_behavior` | What should happen |
| `affected_route` | Screen or route involved |
| `reproduction_steps` | How to reproduce it |
| `additional_context` | Anything else useful |
 
## ⚠️ Limitations
 
- Only part of the collected evidence may fit in the LLM prompt.
- Code search is case-sensitive.
- Secret redaction is best-effort. Don't point it at repositories containing sensitive credentials.
- Selected code excerpts are sent to Groq.
 
## 🗺️ Roadmap
 
- [ ] Tool-calling agent loop
- [ ] Better evidence trimming
- [ ] Case-insensitive search
- [ ] Stronger secret redaction
 
