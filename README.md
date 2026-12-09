# Student Attendance Portal (Node.js + SQLite)

Teachers mark attendance. Students log in and see only their own attendance (overall and subject-wise). Admin manages users and subjects.

## Run on a laptop (no npm install needed)
1. Install Node.js 22.13 or newer (https://nodejs.org, LTS or Current).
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

## Put it online (works on any mobile data, any place)
Free hosts delete the database on restart, so use a paid always-on plan with a persistent disk (about $7/month on Render; check current prices).
1. Create a free GitHub account. Make a new repository and upload all files of this folder (not attendance.db).
2. Create an account at render.com. Click New > Blueprint, pick your repository. render.yaml sets everything up
   (Node 22, start command, 1 GB disk at /var/data, database path).
3. Wait for "Live". Render gives a link like https://mangalam-attendance.onrender.com. Share that link.
4. Open the link, log in as admin / admin123, change the password, add subjects, teachers and students.
5. Admin > Password tab > "Download backup" every week. Keep the file safe.
(Without Blueprint: New > Web Service, start command `node server.js`, Starter plan, add a Disk mounted at /var/data,
 environment variables DB_FILE=/var/data/attendance.db and NODE_VERSION=22.13.0.)

## Files
- server.js   backend: login, roles, REST API, SQLite database (attendance.db is created automatically)
- public/     frontend (index.html), PWA files (manifest.json, sw.js, icon.svg)

## Rules built in
- Only role `teacher` can save attendance. Admin cannot. Students can only read their own data.
- Passwords are hashed (scrypt). Sessions last 7 days. 8 wrong logins from one device = 5 minute lock.
- Minimum attendance is 75% (change LIMIT in public/index.html).
