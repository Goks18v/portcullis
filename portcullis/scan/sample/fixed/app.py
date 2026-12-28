import html

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

import reports
from agent import ShopAgent

app = FastAPI()
agent = ShopAgent()


@app.get("/orders")
def orders(question: str):
    return agent.orders(question)


@app.get("/summary")
def summary(question: str):
    text = agent.ask_model("Summarise this for a customer.", question)
    return HTMLResponse(f"<h1>Summary</h1><p>{html.escape(text)}</p>")


@app.get("/reply")
def reply(question: str, tone: str = "friendly"):
    return agent.ask_model("You are a shop assistant.", question, style=tone)


@app.get("/export")
def export(name: str):
    return reports.load(name)
