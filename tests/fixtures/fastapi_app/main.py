import pickle
import requests
from fastapi import APIRouter, Depends, FastAPI, Query

app = FastAPI()
router = APIRouter(prefix="/v1")


def get_current_user():
    return {"name": "x"}


@router.get("/fetch")
def fetch(url: str = Query(...)):
    return requests.get(url).text


@router.post("/restore")
def restore(blob: bytes, user=Depends(get_current_user)):
    return pickle.loads(blob)


app.include_router(router, prefix="/api")
