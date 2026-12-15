import Pixel from "../../components/pixel";
import { GetServerSideProps } from "next";
import Link from "next/link";
import React, { useEffect, useRef, useState } from "react";
import DOMPurify from "dompurify";
import "/app/globals.scss";
import "./article.scss";
import Layer from "../../components/layout.tsx";
import Tag from "../../components/tag.tsx";
import SellOutlinedIcon from "@mui/icons-material/SellOutlined";
import { getApiUrl } from "../../lib/api";



interface Post {
  id: string;
  metadata: Metadata;
  content: string;
}

interface Metadata {
  category: string | string[];
  date: string;
  description: string;
  title: string;
}

interface ArticleProps {
  initialPost: Post | null;
  postId: string;
  initialError: boolean;
  initialNotFound: boolean;
}

const Article: React.FC<ArticleProps> = ({initialPost, postId, initialError, initialNotFound}) => {
  const [article, setArticle] = useState<Post | null>(null);
  const [hasError, setHasError] = useState(initialError);
  const [isNotFound, setIsNotFound] = useState(initialNotFound);
  const articleContentRef = useRef<HTMLDivElement>(null);
useEffect(() => {
    if (initialPost) {
      setArticle(initialPost);
      return;
    }
    if (!initialError) {
      fetch(`${getApiUrl()}/posts/${encodeURIComponent(postId)}`, {
        method: "GET",
        headers: {
          "Content-Type": "application/json",
        },
      })
        .then((response) => {
          if (response.status === 404) {
            setIsNotFound(true);
            return null;
          }
          if (!response.ok) throw new Error("Post request failed");
          return response.json();
        })
        .then((response) => { if (response) setArticle(response); })
        .catch(() => setHasError(true));
    }
  }, [initialPost, postId, initialError]);

  useEffect(() => {
    if (!article || !articleContentRef.current) return;

    articleContentRef.current.querySelectorAll("pre").forEach((pre) => {
      const code = pre.querySelector<HTMLElement>(":scope > code");
      if (!code) return;

      const languageClass = [...pre.classList, ...code.classList]
        .find((name) => name !== "sourceCode" && /^(python3?|c|cpp|c\+\+|bash|sh|javascript|typescript|js|ts|rust|go|java|html|css|json|yaml|sql|asm|nasm)$/i.test(name));
      const languageNames: Record<string, string> = {
        python: "Python", python3: "Python", c: "C", cpp: "C++", "c++": "C++",
        bash: "Bash", sh: "Shell", javascript: "JavaScript", js: "JavaScript",
        typescript: "TypeScript", ts: "TypeScript", rust: "Rust", go: "Go",
        java: "Java", html: "HTML", css: "CSS", json: "JSON", yaml: "YAML",
        sql: "SQL", asm: "Assembly", nasm: "Assembly",
      };
      pre.dataset.language = languageClass ? languageNames[languageClass.toLowerCase()] : "Code";

      const copyButton = document.createElement("button");
      copyButton.type = "button";
      copyButton.className = "code-copy-button";
      copyButton.textContent = "Copy";
      copyButton.setAttribute("aria-label", "Copy code to clipboard");
      copyButton.addEventListener("click", async () => {
        await navigator.clipboard.writeText(code.innerText || "");
        copyButton.textContent = "Copied";
        window.setTimeout(() => { copyButton.textContent = "Copy"; }, 1600);
      });
      pre.appendChild(copyButton);

      const generatedLines = code.querySelectorAll(":scope > span[id]");
      if (generatedLines.length > 0) {
        code.classList.add("numbered-code");
        return;
      }

      const lines = (code.textContent || "").replace(/\n$/, "").split("\n");
      code.replaceChildren(...lines.map((line) => {
        const span = document.createElement("span");
        span.textContent = line || " ";
        return span;
      }));
      code.classList.add("numbered-code");
    });
  }, [article]);


  if (hasError) {
    return <Layer><div className="posts-state posts-state-error" role="alert">Unable to load this post. Please try again later.</div></Layer>;
  }

  if (isNotFound) {
    return <Layer><div className="posts-state" role="status"><Pixel name="astronaut" size={120} />Post not found.<Link href="/posts" className="back-to-posts">← Back to Posts</Link></div></Layer>;
  }

  if (!article) {
    return (
      <Layer>
        <div className="posts-state" role="status"><span className="posts-state-dot" />Loading...</div>
      </Layer>
    );
  }

  let category = article.metadata.category;
  const sanitizedContent = DOMPurify.sanitize(article.content);
  const sanitizedTitle = DOMPurify.sanitize(article.metadata.title);
  const sanitizedDate = DOMPurify.sanitize(article.metadata.date);

  let categories = Array.isArray(category) ? category : [category];
  

  return (
    <Layer>
      <div className="flex justify-center px-4 py-6 sm:p-10">
        <article className="article-shell pt-6 sm:pt-10 px-4 sm:px-12 lg:px-16 pb-6 sm:pb-10 bg-dr-current_line/40 w-full sm:w-4/5 max-w-5xl h-full rounded-lg overflow-hidden">
          <Link href="/posts" className="back-to-posts">← Back to Posts</Link>
          <header className="article-header">
            <h2 className="text-dr-orange font-grotesk font-bold text-3xl sm:text-4xl flex justify-center text-center">
              {sanitizedTitle}
            </h2>
            <div className="article-tags flex justify-center items-center px-2 flex-wrap gap-1">
              <SellOutlinedIcon/>
              {categories.map((category, key) => (
                  <Tag key={key} name={category}/>
              ))}
            </div>
            <div className="article-byline">
              <h6 className="text-dr-purple">By SolarDebris</h6>
              <span aria-hidden="true">·</span>
              <h6 className="text-dr-foreground">{sanitizedDate}</h6>
            </div>
          </header>
          <div className="article-content" ref={articleContentRef} dangerouslySetInnerHTML={{ __html: sanitizedContent }} />
        </article>
      </div>
    </Layer>
  );
};

export const getServerSideProps: GetServerSideProps = async (context) => {
  const { id } = context.params!;
  try {
    const res = await fetch(`${getApiUrl()}/posts/${encodeURIComponent(String(id))}`);
    if (res.status === 404) {
      return { props: { initialPost: null, postId: String(id), initialError: false, initialNotFound: true } };
    }
    if (!res.ok) throw new Error("Post request failed");
    const post: Post = await res.json();
    return { props: { initialPost: post, postId: String(id), initialError: false, initialNotFound: false } };
  } catch {
    return { props: { initialPost: null, postId: String(id), initialError: true, initialNotFound: false } };
  }
};




export default Article;
