import { GetServerSideProps } from "next";
import React, { useEffect, useRef, useState } from "react";
import DOMPurify from "dompurify";
import "/app/globals.scss";
import "./article.scss";
import Layer from "../../components/layout.tsx";
import Tag from "../../components/tag.tsx";
import SellOutlinedIcon from "@mui/icons-material/SellOutlined";



interface Post {
  id: number;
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
  initialPosts: Post[];
  postId: number;
  initialError: boolean;
}

const Article: React.FC<ArticleProps> = ({initialPosts, postId, initialError}) => {
  const [posts, setPosts] = useState<Post[]>(initialPosts);
  const [article, setArticle] = useState<Post | null>(null);
  const [hasError, setHasError] = useState(initialError);
  const articleContentRef = useRef<HTMLDivElement>(null);
useEffect(() => { if (!initialError && Object.keys(initialPosts).length === 0) {
      fetch("http://localhost:5000/posts", {
        method: "GET",
        headers: {
          "Content-Type": "application/json",
        },
      })
        .then((response) => {
          if (!response.ok) throw new Error("Post request failed");
          return response.json();
        })
        .then((response) => setPosts(response))
        .catch(() => setHasError(true));
    }
  }, [initialPosts, postId, initialError]);

  useEffect(() => {
    if (Object.keys(posts).length > 0) {
      const selectedArticle = posts[postId];
      setArticle(selectedArticle || null);
    }
  }, [posts, postId]);

  useEffect(() => {
    if (!article || !articleContentRef.current) return;

    articleContentRef.current.querySelectorAll("pre").forEach((pre) => {
      const code = pre.querySelector(":scope > code");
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
        <div className="pt-6 sm:pt-14 px-4 sm:px-20 pb-6 sm:pb-10 bg-dr-current_line/40 w-full sm:w-1/2 max-w-4xl h-full rounded-lg overflow-hidden">
          <h2 className="text-dr-orange font-grotesk font-bold text-3xl sm:text-4xl flex justify-center text-center mb-4 underline underline-offset-8 decoration-2">
            {sanitizedTitle}
          </h2>
          <div className="flex justify-center px-4 sm:px-28 pb-10 flex-wrap gap-1">
            <SellOutlinedIcon/>
            {categories.map((category, key) => (
                <Tag key={key} name={category}/>
            ))}
          </div>

          <h6 className="text-dr-purple py-1 flex justify-center">
            By SolarDebris
          </h6>
          <h6 className="text-dr-foreground py-1 pb-7 flex justify-center">
            {sanitizedDate}
          </h6>
          <div ref={articleContentRef} dangerouslySetInnerHTML={{ __html: sanitizedContent }} />
        </div>
      </div>
    </Layer>
  );
};

export const getServerSideProps: GetServerSideProps = async (context) => {
  const { id } = context.params!;
  try {
    const res = await fetch("http://localhost:5000/posts");
    if (!res.ok) throw new Error("Post request failed");
    const posts: Post[] = await res.json();
    return { props: { initialPosts: posts, postId: Number(id), initialError: false } };
  } catch {
    return { props: { initialPosts: [], postId: Number(id), initialError: true } };
  }
};




export default Article;
