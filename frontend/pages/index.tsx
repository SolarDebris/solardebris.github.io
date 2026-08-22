import "/app/globals.scss";
import {
  Apple,
  Code,
  EmojiFlags,
  VpnKey,
  Surfing,
  CellTower,
  //AdbIcon, 
  //AirplayIcon,
  //AndriodIcon,
  //BluetoothOutlinedIcon,
  //CatchingPokemonOutlinedIcon,
  //CoffeeOutlinedIcon,
  //LteMobiledataOutlinedIcon,
  //GamesOutlinedIcon,
  //HeadphonesOutlinedIcon,

} from "@mui/icons-material";
import Layout from "../components/layout.tsx";
import localFont from "next/font/local";


const spaceGrotesk = localFont({
    src: '../public/fonts/SpaceGrotesk-Regular.ttf',
    display: 'swap',
})

const Home = () => {
  return (

    <Layout>
    <div className="flex justify-center px-4 py-6 sm:py-10">
      <div className="pt-6 sm:pt-14 bg-dr-current_line/40 w-full sm:w-3/5 max-w-4xl h-full rounded-lg">
        <div className="text-4xl sm:text-5xl text-dr-red font-bold p-5 sm:p-10 flex justify-center text-center">
          <h1 className={spaceGrotesk.className}>About Me</h1>
        </div>
        <div className="text-base sm:text-lg text-dr-foreground p-5 px-6 sm:px-28 flex justify-center leading-relaxed">
          Hi my name is Alex. I&apos;m a security researcher and ctf player. My work,
          projects, and interests include:
        </div>
        <div className="text-base sm:text-lg text-dr-foreground px-8 sm:px-36 pb-10 sm:pb-16 flex justify-center">
          <ul className="list-disc space-y-2 w-full">
            <li>
                PWN and RE <EmojiFlags />
            </li>
            <li>
                VR on Low Level Network Stacks
            </li>
            <li>
                Embedded Vulnerability Research <Apple />
            </li>
            <li>
                Emulation
            </li>
            <li>
                A little bit of baseband vr <CellTower />
            </li>
            <li>
                Surfing <Surfing /> and Snowboarding
            </li>
            <li>
                Binary Ninja <Code />
            </li>

            <li>Chess</li>
          </ul>
        </div>
      </div>
    </div>
    </Layout>
  );
};

export default Home;
