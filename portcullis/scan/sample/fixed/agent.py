"""Shop assistant. The model picks from fixed choices; it never writes SQL or code."""
import json

from openai import OpenAI

import reports
from store import Store

CHOICES = 'Reply with JSON only: {"status": "open|sent|returned", "days": 1-365, "chart": "bar|line|pie"}'


class ShopAgent:
    def __init__(self):
        self.client = OpenAI()
        self.store = Store("shop.db")

    def ask_model(self, task, question, style=""):
        answer = self.client.chat.completions.create(
            model="gpt-5-mini",
            messages=[{"role": "system", "content": task}, {"role": "user", "content": f"Style: {style}\n{question}"}],
        )
        return answer.choices[0].message.content

    def orders(self, question):
        choice = json.loads(self.ask_model(CHOICES, question))
        return self.store.recent(choice["status"], int(choice["days"]))

    def chart(self, question):
        choice = json.loads(self.ask_model(CHOICES, question))
        return reports.draw(choice["chart"], self.orders(question))
