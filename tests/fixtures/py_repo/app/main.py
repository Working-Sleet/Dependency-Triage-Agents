import requests as rq
from yaml import load, FullLoader


def fetch(url):
    return rq.get(url, timeout=5).text


def read_config(data):
    return load(data, Loader=FullLoader)
