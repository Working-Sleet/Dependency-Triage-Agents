from bs4 import BeautifulSoup
from . import main


def title(html):
    soup = BeautifulSoup(html, "html.parser")
    return soup.title
