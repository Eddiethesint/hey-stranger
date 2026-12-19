# Hey Stranger – random video chat starter

## Run locally
    npm install
    npm start
Open http://localhost:3000 in two browser tabs (allow camera/mic in both).

## Deploy free on Render
1. Push this folder to a GitHub repo.
2. On render.com: New > Web Service > connect the repo.
3. Build command: `npm install`   Start command: `npm start`   Plan: Free.
4. Open the URL Render gives you. (Free services sleep after inactivity, so the first visit is slow.)

## Before you go public
- Add a TURN server in public/index.html (ICE_CONFIG). Without one, roughly 10-20% of users can't connect.
- Add a Terms page and a contact email for abuse reports.
- Add automated nudity detection (e.g. NSFW.js running in the browser) and block flagged video.
- Reports/bans are stored in memory and reset on restart. Move them to a database as you grow.
- Check the laws that apply to you for operating a platform with user-generated video.
