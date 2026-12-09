# Student Attendance Portal (Node.js + SQLite)

Teachers mark attendance. Students log in and see only their own attendance (overall and subject-wise). Admin manages users and subjects.

## Run on a laptop (no npm install needed)
1. Install Node.js 22.13 or newer (https://nodejs.org, LTS or Current). (Running on a laptop needs no `npm install`.)
2. Open a terminal in this folder and run:  `node server.js`
3. Open http://localhost:3000 and log in as `admin` / `admin123`. Change the password first.
4. The terminal prints a "Share on same WiFi" link. Students on the same WiFi open it on their phone.
   On a phone, use browser menu > "Add to Home screen" to install it like an app.

## First-time setup (as admin)
1. Subjects tab: add your subjects.
2. Users tab: add teachers and students (students need Course: BSc CS or BCA, and Year 1-3). Student username = roll number. Initial password = username
   (username + 123 if shorter than 6 characters). Tell students to change it after first login.
3. Teachers log in and use Mark > pick date + subject > choose Course and Year > P/A > Save.
   Only the students shown on screen are saved, so BCA and BSc CS are never mixed up.

## Put it online for FREE with permanent data (Render Free + Neon Postgres)
The web app runs on Render (free). All data is stored in a free Neon Postgres database, so it is NOT lost when Render restarts.
1. neon.com: create a free project (region Singapore). Copy the connection string (starts with postgresql://).
2. Upload this folder to your GitHub repository (all files, including the `public` folder).
3. render.com: New > Web Service > your repository. Settings:
   - Region: Singapore, Instance type: Free
   - Build Command: `npm install`    Start Command: `node server.js`
   - Environment variables: `DATABASE_URL` = your Neon connection string, `NODE_VERSION` = `22.13.0`
4. After "Live", open the link. Log in as admin / admin123 and change the password.
5. Free Render sleeps after ~15 minutes idle; the first open can take about a minute. Data stays safe in Neon.
6. Admin > Password tab > "Download backup" every week.
If the log says "channel_binding", delete `&channel_binding=require` from the end of DATABASE_URL.

## Files
- server.js   backend: login, roles, REST API. Database: Postgres if DATABASE_URL is set, otherwise a local SQLite file (attendance.db)
- public/     frontend (index.html), PWA files (manifest.json, sw.js, icon.svg)

## Rules built in
- Only role `teacher` can save attendance. Admin cannot. Students can only read their own data.
- Passwords are hashed (scrypt). Sessions last 7 days. 8 wrong logins from one device = 5 minute lock.
- Minimum attendance is 75% (change LIMIT in public/index.html).
