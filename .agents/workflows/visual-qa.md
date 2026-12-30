# SecureChain: Visual QA Workflow (8 GB RAM Safe)

1. Build frontend: `npm --prefix frontend run build`
2. Start Vite preview (`npm --prefix frontend run preview -- --port 4175 --host 127.0.0.1`)
3. Capture sequentially:
   ```powershell
   C:\Users\DELL\.gemini\config\lib\skills-venv\Scripts\python.exe C:\Users\DELL\.gemini\config\skills\visual-qa\scripts\capture.py http://127.0.0.1:4175/ --out visual-qa-out
   ```
4. Inspect `visual-qa-out/desktop-1440.png` and `visual-qa-out/mobile-375.png` via `read_file`.
