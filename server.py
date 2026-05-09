#!/usr/bin/env python3
"""
Запускает только уязвимый API-сервер без атак.
Используй этот файл для ручного тестирования через curl или браузер.

Запуск:  python3 server.py
Docs:    http://localhost:8000/docs
"""
import uvicorn
from api.app import app

if __name__ == "__main__":
    print("Сервер запущен → http://localhost:8000")
    print("Документация  → http://localhost:8000/docs")
    print("Остановить    → Ctrl+C\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)
