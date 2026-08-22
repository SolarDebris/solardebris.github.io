import "/app/globals.scss";
import Layout from "../../components/layout.tsx";
import { Paper, Box, Stack, CssBaseline, Container } from "@mui/material";
import { Twitter, Markunread, GitHub, LinkedIn } from "@mui/icons-material";
import localFont from "next/font/local";


const spaceGrotesk = localFont({
    src: '../../public/fonts/SpaceGrotesk-Regular.ttf',
    display: 'swap',
})

const Contact = () => {
  return (
    <Layout> 
        <div className="flex justify-center px-4 py-6 sm:py-10">
          <div className="pt-6 sm:pt-14 bg-dr-current_line/40 w-full sm:w-2/5 h-full rounded-lg max-w-4xl">
            <div className="text-4xl sm:text-5xl text-dr-red font-bold px-5 py-8 sm:p-10 flex justify-center text-center">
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
