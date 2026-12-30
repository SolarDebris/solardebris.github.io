from glob import glob
from pathlib import Path

from flask import Flask, jsonify


app = Flask(__name__)


@app.after_request
def set_security_headers(response):
    # The API is only consumed same-origin through the frontend's /api proxy,
    # so no cross-origin access is granted.
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


CONTENT_ROOT = Path(__file__).resolve().parent.parent
BLOG_ENTRIES = CONTENT_ROOT / "blog_entries"
HTML_FILES = CONTENT_ROOT / "html_files"


def available_articles():
    articles = []
    for markdown_name in glob(str(BLOG_ENTRIES / "*.md")):
        markdown_path = Path(markdown_name)
        html_path = HTML_FILES / f"{markdown_path.stem}.html"
        if html_path.exists():
            articles.append((markdown_path.stem, markdown_path, html_path))
    return articles


def parse_metadata(markdown_path):
    post = markdown_path.read_text()
    metadata = post.split("---")[1]
    values = {}
    for line in metadata.split("\n"):
        key, separator, value = line.partition(":")
        if separator:
            values[key] = value
    values["category"] = values["category"].split(",")
    return values


def serialize_post(slug, markdown_path, html_path, include_content=False):
    post = {"id": slug, "metadata": parse_metadata(markdown_path)}
    if include_content:
        post["content"] = html_path.read_text()
    return post


@app.route("/posts", methods=["GET"])
def posts():
    return {
        slug: serialize_post(slug, markdown_path, html_path)
        for slug, markdown_path, html_path in available_articles()
    }


@app.route("/posts/<string:post_slug>", methods=["GET"])
def post(post_slug):
    for slug, markdown_path, html_path in available_articles():
        if slug == post_slug:
            return serialize_post(slug, markdown_path, html_path, include_content=True)
    return jsonify({"error": "Post not found"}), 404


if __name__ == "__main__":
    app.run(debug=False)
