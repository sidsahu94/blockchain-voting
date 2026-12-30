#!/usr/bin/env bash
# .render-build.sh
rm -rf node_modules
rm -f package-lock.json
npm install
npm rebuild sqlite3 --build-from-source