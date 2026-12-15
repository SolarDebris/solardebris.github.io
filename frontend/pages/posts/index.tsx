import Pixel from "../../components/pixel";
import localFont from 'next/font/local';
import React, { useEffect, useState } from "react";
import "./article.scss";
import Layer from "../../components/layout.tsx";
import ArticleBox from "../../components/article_box.tsx";
import { getApiUrl } from "../../lib/api";

interface Post {
  id: string;
  metadata: Metadata;
}

interface Metadata {
  category: string | string[];
  date: string;
  description: string;
  title: string;
}

interface PostsProps {
  initialPosts: Post[];
  initialError: boolean;
}

const spaceGrotesk = localFont({
    src: '../../public/fonts/SpaceGrotesk-Regular.ttf',
    display: 'swap',
})

export async function  getServerSideProps() {
  try {
    const res = await fetch(`${getApiUrl()}/posts`);
    if (!res.ok) throw new Error("Posts request failed");
    const posts: Post[] = await res.json();
    return { props: { initialPosts: posts, initialError: false } };
  } catch {
    return { props: { initialPosts: [], initialError: true } };
  }
};



const Posts: React.FC<PostsProps> = ({ initialPosts, initialError }) => {
  const [posts, setPosts] = useState<Post[]>(initialPosts);
  const [isLoading, setIsLoading] = useState(!initialError && Object.keys(initialPosts).length === 0);
  const [hasError, setHasError] = useState(initialError);

useEffect(() => { if (!initialError && Object.keys(initialPosts).length === 0) {
      fetch(`${getApiUrl()}/posts`, {
        method: "GET",
        headers: {
          "Content-Type": "application/json",
        },
      })
        .then((response) => {
          if (!response.ok) throw new Error("Posts request failed");
          return response.json();
        })
        .then((response) => setPosts(response))
        .catch(() => setHasError(true))
        .finally(() => setIsLoading(false));
    }
  }, [initialPosts, initialError]);

  const articles = Object.values(posts);

  return (
    <Layer>
        <div className="flex justify-center px-4 py-6 sm:py-10">
          <div className="pt-6 sm:pt-10 bg-dr-current_line/40 w-full h-full rounded-lg max-w-4xl">
            <div className="text-4xl sm:text-5xl text-dr-purple font-bold pt-3 pb-6 flex flex-col gap-4 items-center">
              <Pixel name="disk" size={64} />
              <h1 className={spaceGrotesk.className}>Posts</h1>
            </div>
            {isLoading && <div className="posts-state" role="status"><span className="posts-state-dot" />Loading posts...</div>}
            {hasError && <div className="posts-state posts-state-error" role="alert">Unable to load posts. Please try again later.</div>}
            {!isLoading && !hasError && <div className="articles-grid">
                {articles.map((post) => (
                    <ArticleBox
                      key={post.id}
                      metadata={post.metadata}
                      content=""
                      id={post.id}
                    />
                ))}
            </div>}
          </div>
        </div>

    </Layer>
  );
};


export default Posts;
