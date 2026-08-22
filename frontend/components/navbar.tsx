//'use client'

import * as React from "react";
//import { Link, NavLink } from "react-router-dom";
import Link from 'next/link';
import localFont from 'next/font/local';
import {
  IconButton,
  Button,
} from "@mui/material";
import "/app/globals.scss";
import Logo from "../public/images/logo.png"


const spaceGrotesk = localFont({
    src: '../public/fonts/SpaceGrotesk-Regular.ttf',
    display: 'swap',
})




const Navbar = () => {
  return (
    <div className="bg-dr-current_line text-dr-cyan w-full flex justify-center min-h-16">
        <div className="flex w-full max-w-4xl justify-between items-center px-4">
            <div className="flex items-center gap-2">
                <IconButton
                    size="medium"
                    edge="start"
                    color="inherit"
                    aria-label="logo"
                >
                    <a href="https://github.com/SolarDebris">
                        {/* A native image avoids Next 14's fetchPriority warning for this 36px icon. */}
                        {/* eslint-disable-next-line @next/next/no-img-element */}
                        <img src={Logo.src} alt="SD" width="36" height="36" className="rounded-full"/>
                    </a>
                </IconButton>
                <p className={spaceGrotesk.className}>SolarDebris</p>
            </div>
            <nav className="flex items-center">
                <Button color="inherit" size="small">
                    <Link className="text-dr-cyan" href="/">
                    <p className={spaceGrotesk.className}>
                    Home $
                    </p>
                    </Link>
                </Button>
                <Button color="inherit" size="small">
                    <Link className="text-dr-cyan" href="/posts">
                    <p className={spaceGrotesk.className}>
                    ./ Posts
                    </p>
                    </Link>
                </Button>
                <Button color="inherit" size="small">
                    <Link className="text-dr-cyan" href="/contact">
                    <p className={spaceGrotesk.className}>
                    ./ Contact
                    </p>
                    </Link>
                </Button>
            </nav>
        </div>
    </div>
  );
};

export default Navbar;
