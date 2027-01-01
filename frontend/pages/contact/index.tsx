import Pixel from "../../components/pixel";
import "/app/globals.scss";
import Layout from "../../components/layout.tsx";
import { Paper, Box, Stack, CssBaseline, Container } from "@mui/material";
import Twitter from "@mui/icons-material/Twitter";
import Markunread from "@mui/icons-material/Markunread";
import GitHub from "@mui/icons-material/GitHub";
import LinkedIn from "@mui/icons-material/LinkedIn";
import localFont from "next/font/local";


const spaceGrotesk = localFont({
    src: '../../public/fonts/SpaceGrotesk-Regular.ttf',
    display: 'swap',
})

const Contact = () => {
  return (
    <Layout> 
        <div className="flex justify-center px-4 py-6 sm:py-10">
          <div className="pt-6 sm:pt-10 bg-dr-current_line/40 w-full h-full rounded-lg max-w-xl">
            <div className="text-4xl sm:text-5xl text-dr-purple font-bold pt-3 pb-6 flex flex-col gap-4 items-center">
              <Pixel name="satellite" size={80} />
              <h1 className={spaceGrotesk.className}>Contact Me</h1>
            </div>
            <div className="text-base sm:text-lg text-dr-foreground px-6 pb-10 sm:pb-16 flex justify-center">
              <ul className="space-y-3 break-words min-w-0 contact-list">
                <li>
                  <Markunread />:<a href="mailto:alexanderschmith@protonmail.com"> alexanderschmith@protonmail.com</a>
                </li>
                <li>
                  <GitHub />:{" "}
                  <a href="https://github.com/SolarDebris">SolarDebris</a>
                </li>
                <li>Discord: solardebris</li>
              </ul>
            </div>
          </div>
        </div>
    </Layout>
  );
};

export default Contact;
