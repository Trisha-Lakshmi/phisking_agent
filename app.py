from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from agent import PhishingAgent

app = FastAPI()
templates = Jinja2Templates(directory="templates")
agent = PhishingAgent()

class URLRequest(BaseModel):
    url: str

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.post("/analyze")
async def analyze(data: URLRequest):
    result = agent.run(data.url)
    return result
