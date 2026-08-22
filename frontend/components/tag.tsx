import "/app/globals.scss";
import * as React from "react";
import { Chip } from "@mui/material";
import localFont from "next/font/local";

interface Tag {
    name: string
}

const spaceGrotesk = localFont({
     src: '../public/fonts/SpaceGrotesk-Regular.ttf',
     display: 'swap',
})


const Tag: React.FC<Tag> = (props) => {

  return (

    <div className="px-2 opacity-85 tag-wrapper">

        <Chip 
            className={spaceGrotesk.className}
            tabIndex={0}
            sx={{
                bgcolor: "#6272a4",
                color: "#8be9fd",
                bgopacity: 0.5,
                boxShadow: 3,
                "& > :not(style)": {

                },
            }}        

            label={props.name} />
    </div>
  );
};

export default Tag;
