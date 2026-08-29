#!/bin/bash

docker build -t solardebris-website:production .
docker run --rm -p 3000:3000 solardebris-website:production
