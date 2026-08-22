import "/app/globals.scss";
import * as React from "react";
import Link from "next/link";
import { Paper, Chip } from "@mui/material";
import Tag from "../components/tag.tsx";
import SellOutlinedIcon from '@mui/icons-material/SellOutlined';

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

const ArticleBox: React.FC<Post> = (props) => {

  //const sanitized_category = DOMPurify.sanitize(props.metadata.category);
  //const sanitized_title = DOMPurify.sanitize(props.metadata.title);
  //const sanitized_date = DOMPurify.sanitize(props.metadata.date);
  //const sanitized_description = DOMPurify.sanitize(props.metadata.description);
  let category = props.metadata.category


  const categories = Array.isArray(category) ? category : [category];

  return (
    <Paper elevation={12} className="article-card">
      <h2 className="text-dr-orange font-bold text-xl sm:text-2xl underline underline-offset-8 decoration-2 text-center">
        <Link href={"/posts/" + props.id}>
            {props.metadata.title}
        </Link>
      </h2>
      <div className="flex justify-center items-center flex-wrap gap-2">
        <SellOutlinedIcon/>
        {categories.map((category,key) => (
            <Tag key={key} name={category}/>
        ))}
      </div>
      <div className="article-card-meta">
        <h6 className="text-dr-purple">By SolarDebris</h6>
        <h6 className="text-dr-foreground">{props.metadata.date}</h6>
      </div>
      <p className="text-dr-foreground article-card-description">{props.metadata.description}</p>
      <Chip
        label="Read More"
        component={Link}
        href={"/posts/" + props.id}
        clickable
      />
    </Paper>
  );
};

export default ArticleBox;
