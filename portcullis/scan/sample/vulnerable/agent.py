"""Shop assistant. Turns a question into SQL, a chart, or a tool call."""
from openai import OpenAI

import reports
from store import Store


class ShopAgent:
    def __init__(self):
        self.client = OpenAI()
        self.store = Store("shop.db")

    def ask_model(self, task, question):
        answer = self.client.chat.completions.create(
            model="gpt-5-mini",
            messages=[{"role": "system", "content": task}, {"role": "user", "content": question}],
        )
        return answer.choices[0].message.content

    def orders(self, question):
        sql = self.ask_model("Write one SQLite query for the orders table. Reply with SQL only.", question)
        return self.store.query(sql)

    def chart(self, question):
        code = self.ask_model("Write matplotlib code that draws this. Reply with code only.", question)
        return reports.draw(strip_fence(code), self.orders(question))


def strip_fence(text):
    return text.replace("```python", "").replace("```", "").strip()
