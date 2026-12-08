require("dotenv").config();
const express = require("express");
const http = require("http");
const path = require("path");
const session = require("express-session");
const SQLiteStoreFactory = require("connect-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const axios = require("axios");
const { Server } = require("socket.io");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = Number(process.env.PORT || 3000);
const SQLiteStore = SQLiteStoreFactory(session);
const dataDir = path.join(__dirname, "data");
require("fs").mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "immortal.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS one_admin_only ON users(role) WHERE role='admin';
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, details TEXT,
 location TEXT, event_date TEXT, created_by INTEGER REFERENCES users(id),
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS suggestions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, details TEXT, status TEXT DEFAULT 'open',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS votes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, suggestion_id INTEGER NOT NULL REFERENCES suggestions(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id), UNIQUE(suggestion_id,user_id)
);
CREATE TABLE IF NOT EXISTS contributions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL, phone TEXT NOT NULL, checkout_request_id TEXT UNIQUE,
 merchant_request_id TEXT, mpesa_receipt TEXT UNIQUE, status TEXT NOT NULL DEFAULT 'pending',
 result_desc TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, paid_at TEXT
);
CREATE TABLE IF NOT EXISTS contribution_requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 amount INTEGER NOT NULL, due_date TEXT NOT NULL, note TEXT,
 status TEXT NOT NULL DEFAULT 'open', overdue_notified INTEGER NOT NULL DEFAULT 0,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS expenses (
 id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, amount INTEGER NOT NULL,
 details TEXT, created_by INTEGER REFERENCES users(id), created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS notifications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id),
 title TEXT NOT NULL, body TEXT NOT NULL, type TEXT DEFAULT 'info',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, read_at TEXT
);
`);

const adminExists = db.prepare("SELECT id FROM users WHERE role='admin'").get();
if (!adminExists && process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,'admin')")
    .run(process.env.ADMIN_NAME || "IMMORTAL Admin", process.env.ADMIN_EMAIL.toLowerCase(), hash);
  console.log("Initial admin account created from .env");
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "200kb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: dataDir }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*12 }
}));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/auth", rateLimit({ windowMs: 15*60*1000, limit: 30 }));

function safeUser(user) { return { id:user.id, name:user.name, email:user.email, phone:user.phone, role:user.role }; }
function notify(userId, title, body, type="info") {
  const result = db.prepare("INSERT INTO notifications(user_id,title,body,type) VALUES(?,?,?,?)").run(userId || null,title,body,type);
  io.emit("notification", { id:Number(result.lastInsertRowid), user_id:userId || null, title, body, type });
}
function notifyAll(title, body, type="info") {
  const users = db.prepare("SELECT id FROM users").all();
  for (const u of users) notify(u.id,title,body,type);
}
function auth(req,res,next) {
  if (!req.session.user) return res.status(401).json({ error:"Please sign in." });
  next();
}
function admin(req,res,next) {
  if (!req.session.user || req.session.user.role !== "admin") return res.status(403).json({ error:"Administrator access required." });
  next();
}
function csrf(req,res,next) {
  if (["GET","HEAD","OPTIONS"].includes(req.method)) return next();
  const token = req.get("x-csrf-token");
  if (!token || token !== req.session.csrfToken) return res.status(403).json({error:"Security token expired. Refresh and try again."});
  next();
}
app.use("/api", (req,res,next) => {
  if (req.path === "/mpesa/callback") return next();
  if (req.path.startsWith("/auth/login") || req.path.startsWith("/auth/register") || req.path === "/auth/me") return next();
  auth(req,res,()=>csrf(req,res,next));
});

app.get("/api/auth/me",(req,res)=>res.json({ user:req.session.user || null, csrfToken:req.session.csrfToken || null }));
app.post("/api/auth/register", async (req,res)=>{
  if (process.env.ALLOW_PUBLIC_REGISTRATION !== "true") return res.status(403).json({error:"Accounts are created by the IMMORTAL administrator."});
  const {name,email,password,phone} = req.body || {};
  if (!name || !email || !password || password.length < 10) return res.status(400).json({error:"Enter your name, email and a password of at least 10 characters."});
  try {
    const hash = await bcrypt.hash(password,12);
    const result = db.prepare("INSERT INTO users(name,email,phone,password_hash) VALUES(?,?,?,?)")
      .run(name.trim(),email.trim().toLowerCase(),phone || null,hash);
    req.session.user = safeUser(db.prepare("SELECT * FROM users WHERE id=?").get(result.lastInsertRowid));
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    notifyAll("New IMMORTAL member", `${name.trim()} joined the community.`);
    res.json({user:req.session.user,csrfToken:req.session.csrfToken});
  } catch(e) { res.status(400).json({error:e.code==="SQLITE_CONSTRAINT_UNIQUE" ? "That email is already registered." : "Could not create account."}); }
});
app.post("/api/auth/login", async (req,res)=>{
  const {email,password} = req.body || {};
  const user = db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").trim().toLowerCase());
  if (!user || !(await bcrypt.compare(password || "",user.password_hash))) return res.status(401).json({error:"Incorrect email or password."});
  req.session.regenerate(err=>{
    if(err) return res.status(500).json({error:"Could not start session."});
    req.session.user = safeUser(user);
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    res.json({user:req.session.user,csrfToken:req.session.csrfToken});
  });
});
app.post("/api/auth/logout",auth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get("/api/dashboard",auth,(req,res)=>{
  const members = db.prepare("SELECT COUNT(*) n FROM users").get().n;
  const paid = db.prepare("SELECT COALESCE(SUM(amount),0) n FROM contributions WHERE status='paid'").get().n;
  const expenses = db.prepare("SELECT COALESCE(SUM(amount),0) n FROM expenses").get().n;
  const events = db.prepare("SELECT * FROM events WHERE event_date >= date('now') ORDER BY event_date LIMIT 5").all();
  const latest = db.prepare("SELECT n.*,u.name FROM notifications n LEFT JOIN users u ON u.id=n.user_id WHERE n.user_id IS NULL OR n.user_id=? ORDER BY n.id DESC LIMIT 8").all(req.session.user.id);
  res.json({members,paid,expenses,balance:paid-expenses,events,notifications:latest});
});
app.get("/api/members",auth,(req,res)=>res.json(db.prepare("SELECT id,name,email,phone,role,created_at FROM users ORDER BY name").all()));
app.get("/api/messages",auth,(req,res)=>res.json(db.prepare("SELECT m.id,m.body,m.created_at,u.name,u.id user_id FROM messages m JOIN users u ON u.id=m.user_id ORDER BY m.id DESC LIMIT 100").all().reverse()));
app.post("/api/messages",auth,(req,res)=>{
  const body=String(req.body.body||"").trim();
  if(!body || body.length>2000) return res.status(400).json({error:"Message must contain 1–2000 characters."});
  const r=db.prepare("INSERT INTO messages(user_id,body) VALUES(?,?)").run(req.session.user.id,body);
  const msg={id:Number(r.lastInsertRowid),body,name:req.session.user.name,user_id:req.session.user.id,created_at:new Date().toISOString()};
  io.emit("message",msg); res.json(msg);
});
app.get("/api/events",auth,(req,res)=>res.json(db.prepare("SELECT e.*,u.name creator FROM events e LEFT JOIN users u ON u.id=e.created_by ORDER BY event_date").all()));
app.post("/api/events",auth,(req,res)=>{
  const {title,details,location,event_date}=req.body||{};
  if(!title || !event_date) return res.status(400).json({error:"Event title and date are required."});
  const r=db.prepare("INSERT INTO events(title,details,location,event_date,created_by) VALUES(?,?,?,?,?)").run(title,details||"",location||"",event_date,req.session.user.id);
  notifyAll("New group event",`${req.session.user.name} added: ${title}`,"event");
  res.json({id:Number(r.lastInsertRowid)});
});
app.delete("/api/events/:id",admin,(req,res)=>{db.prepare("DELETE FROM events WHERE id=?").run(req.params.id);notifyAll("Event updated","An event was removed by the administrator.");res.json({ok:true});});
app.get("/api/suggestions",auth,(req,res)=>res.json(db.prepare(`
 SELECT s.*,u.name, (SELECT COUNT(*) FROM votes v WHERE v.suggestion_id=s.id) votes,
 EXISTS(SELECT 1 FROM votes v WHERE v.suggestion_id=s.id AND v.user_id=?) voted
 FROM suggestions s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC`).all(req.session.user.id)));
app.post("/api/suggestions",auth,(req,res)=>{
 const {title,details}=req.body||{}; if(!title) return res.status(400).json({error:"Suggestion title is required."});
 db.prepare("INSERT INTO suggestions(user_id,title,details) VALUES(?,?,?)").run(req.session.user.id,title,details||"");
 notifyAll("New group suggestion",`${req.session.user.name} suggested: ${title}`,"suggestion");res.json({ok:true});
});
app.post("/api/suggestions/:id/vote",auth,(req,res)=>{
 try {db.prepare("INSERT INTO votes(suggestion_id,user_id) VALUES(?,?)").run(req.params.id,req.session.user.id);res.json({ok:true});}
 catch(e){res.status(400).json({error:"You have already voted, or this suggestion does not exist."});}
});
app.patch("/api/suggestions/:id",admin,(req,res)=>{
 const status=["open","approved","rejected","completed"].includes(req.body.status)?req.body.status:"open";
 db.prepare("UPDATE suggestions SET status=? WHERE id=?").run(status,req.params.id);res.json({ok:true});
});

app.get("/api/funds",auth,(req,res)=>{
 const contributions=db.prepare("SELECT c.*,u.name FROM contributions c JOIN users u ON u.id=c.user_id ORDER BY c.id DESC LIMIT 100").all();
 const expenses=db.prepare("SELECT e.*,u.name creator FROM expenses e LEFT JOIN users u ON u.id=e.created_by ORDER BY e.id DESC LIMIT 50").all();
 res.json({contributions,expenses});
});
app.post("/api/expenses",admin,(req,res)=>{
 const {title,amount,details}=req.body||{};
 if(!title || !Number.isInteger(Number(amount)) || Number(amount)<=0) return res.status(400).json({error:"Enter an expense title and positive amount in KES."});
 db.prepare("INSERT INTO expenses(title,amount,details,created_by) VALUES(?,?,?,?)").run(title,Number(amount),details||"",req.session.user.id);
 notifyAll("Group expense recorded",`${title}: KES ${Number(amount).toLocaleString()}`,"funds");res.json({ok:true});
});

// Safaricom Daraja STK Push. Credentials must be configured in .env.
function darajaBase(){return process.env.MPESA_ENV==="production"?"https://api.safaricom.co.ke":"https://sandbox.safaricom.co.ke";}
async function mpesaToken(){
 const key=process.env.MPESA_CONSUMER_KEY,secret=process.env.MPESA_CONSUMER_SECRET;
 if(!key||!secret) throw new Error("Daraja credentials are not configured.");
 const auth=Buffer.from(`${key}:${secret}`).toString("base64");
 const r=await axios.get(`${darajaBase()}/oauth/v1/generate?grant_type=client_credentials`,{headers:{Authorization:`Basic ${auth}`}});
 return r.data.access_token;
}
app.post("/api/mpesa/stk",auth,async(req,res)=>{
 try{
  const {phone,amount}=req.body||{};
  const value=Number(amount);
  if(!/^254[17]\d{8}$/.test(String(phone||""))) return res.status(400).json({error:"Use Kenyan phone format 2547XXXXXXXX or 2541XXXXXXXX."});
  if(!Number.isInteger(value)||value<1||value>150000) return res.status(400).json({error:"Enter a whole-number amount between KES 1 and 150,000."});
  const required=["MPESA_SHORTCODE","MPESA_PASSKEY","MPESA_CALLBACK_URL"];
  if(required.some(k=>!process.env[k])) return res.status(503).json({error:"Complete the Daraja shortcode, passkey and public HTTPS callback configuration first."});
  const token=await mpesaToken();
  const timestamp=new Date().toISOString().replace(/[-:TZ.]/g,"").slice(0,14);
  const shortcode=process.env.MPESA_SHORTCODE;
  const password=Buffer.from(`${shortcode}${process.env.MPESA_PASSKEY}${timestamp}`).toString("base64");
  const r=await axios.post(`${darajaBase()}/mpesa/stkpush/v1/processrequest`,{
   BusinessShortCode:shortcode,Password:password,Timestamp:timestamp,TransactionType:"CustomerPayBillOnline",
   Amount:value,PartyA:String(phone),PartyB:shortcode,PhoneNumber:String(phone),
   CallBackURL:process.env.MPESA_CALLBACK_URL,AccountReference:(process.env.MPESA_ACCOUNT_REFERENCE||"IMMORTAL").slice(0,12),
   TransactionDesc:(process.env.MPESA_TRANSACTION_DESC||"Group contribution").slice(0,13)
  },{headers:{Authorization:`Bearer ${token}`}});
  db.prepare("INSERT INTO contributions(user_id,amount,phone,checkout_request_id,merchant_request_id,status) VALUES(?,?,?,?,?,'pending')")
   .run(req.session.user.id,value,String(phone),r.data.CheckoutRequestID,r.data.MerchantRequestID);
  res.json({ok:true,message:"STK Push sent. Enter your M-Pesa PIN on your phone to complete payment."});
 }catch(e){console.error("M-Pesa error:",e.response?.data||e.message);res.status(502).json({error:e.response?.data?.errorMessage||e.response?.data?.ResponseDescription||e.message||"M-Pesa request failed."});}
});
app.post("/api/mpesa/callback",(req,res)=>{
 try{
  const cb=req.body?.Body?.stkCallback;
  if(!cb) return res.json({ResultCode:0,ResultDesc:"Accepted"});
  const row=db.prepare("SELECT * FROM contributions WHERE checkout_request_id=?").get(cb.CheckoutRequestID);
  if(row){
   if(Number(cb.ResultCode)===0){
    const items=cb.CallbackMetadata?.Item||[];
    const receipt=items.find(x=>x.Name==="MpesaReceiptNumber")?.Value;
    const phone=items.find(x=>x.Name==="PhoneNumber")?.Value;
    db.prepare("UPDATE contributions SET status='paid',mpesa_receipt=?,paid_at=CURRENT_TIMESTAMP,result_desc=? WHERE checkout_request_id=?")
     .run(receipt||null,cb.ResultDesc,cb.CheckoutRequestID);
    const payer=db.prepare("SELECT name FROM users WHERE id=?").get(row.user_id);
    db.prepare("UPDATE contribution_requests SET status='paid' WHERE user_id=? AND amount=? AND status IN ('open','overdue')").run(row.user_id,row.amount);
    notifyAll("M-Pesa payment received",`${payer?.name||"A member"} paid KES ${row.amount}${receipt?` (Receipt: ${receipt})`:""}.`,"payment");
   }else{
    db.prepare("UPDATE contributions SET status='failed',result_desc=? WHERE checkout_request_id=?").run(cb.ResultDesc,cb.CheckoutRequestID);
    notify(row.user_id,"M-Pesa payment not completed",cb.ResultDesc||"The payment was not completed.","warning");
   }
  }
 }catch(e){console.error("Callback processing error:",e);}
 res.json({ResultCode:0,ResultDesc:"Accepted"});
});
app.post("/api/contribution-requests",admin,(req,res)=>{
 const {user_id,amount,due_date,note}=req.body||{};
 const value=Number(amount);
 if(!Number.isInteger(Number(user_id))||!Number.isInteger(value)||value<1||!/^\\d{4}-\\d{2}-\\d{2}$/.test(String(due_date||"")))
  return res.status(400).json({error:"Choose a member, a positive KES amount and a valid due date."});
 const member=db.prepare("SELECT id,name FROM users WHERE id=? AND role='member'").get(Number(user_id));
 if(!member) return res.status(404).json({error:"Member account not found."});
 db.prepare("INSERT INTO contribution_requests(user_id,amount,due_date,note) VALUES(?,?,?,?)").run(member.id,value,due_date,note||"");
 notify(member.id,"Contribution requested",`Please contribute KES ${value} by ${due_date}.${note?" "+note:""}`,"funds");
 res.json({ok:true});
});
app.get("/api/contribution-requests",auth,(req,res)=>{
 const rows=req.session.user.role==="admin"
  ? db.prepare("SELECT r.*,u.name FROM contribution_requests r JOIN users u ON u.id=r.user_id ORDER BY r.due_date").all()
  : db.prepare("SELECT r.*,u.name FROM contribution_requests r JOIN users u ON u.id=r.user_id WHERE r.user_id=? ORDER BY r.due_date").all(req.session.user.id);
 res.json(rows);
});
// Periodically flag unpaid contribution requests after their due date.
function flagOverdueRequests(){
 const due=db.prepare("SELECT r.*,u.name FROM contribution_requests r JOIN users u ON u.id=r.user_id WHERE r.status='open' AND r.due_date < date('now') AND r.overdue_notified=0").all();
 for(const r of due){
  db.prepare("UPDATE contribution_requests SET status='overdue',overdue_notified=1 WHERE id=?").run(r.id);
  notifyAll("Overdue group contribution",`${r.name} has an overdue contribution of KES ${r.amount}.`,"warning");
 }
}
setInterval(flagOverdueRequests, 60*60*1000);
flagOverdueRequests();

app.get("/api/notifications",auth,(req,res)=>res.json(db.prepare("SELECT * FROM notifications WHERE user_id IS NULL OR user_id=? ORDER BY id DESC LIMIT 100").all(req.session.user.id)));
app.post("/api/notifications/:id/read",auth,(req,res)=>{db.prepare("UPDATE notifications SET read_at=CURRENT_TIMESTAMP WHERE id=? AND (user_id IS NULL OR user_id=?)").run(req.params.id,req.session.user.id);res.json({ok:true});});

app.post("/api/admin/users",admin,async(req,res)=>{
 const {name,email,password,phone}=req.body||{};
 if(!name||!email||!password||password.length<10) return res.status(400).json({error:"Name, email and a password of at least 10 characters are required."});
 try{const hash=await bcrypt.hash(password,12);db.prepare("INSERT INTO users(name,email,phone,password_hash) VALUES(?,?,?,?)").run(name,email.toLowerCase(),phone||null,hash);notifyAll("New member account",`${name} was added to IMMORTAL.`);res.json({ok:true});}
 catch(e){res.status(400).json({error:"Could not add account. Check whether the email already exists."});}
});
app.patch("/api/admin/users/:id",admin,(req,res)=>{
 const {name,phone}=req.body||{};db.prepare("UPDATE users SET name=COALESCE(?,name),phone=COALESCE(?,phone) WHERE id=? AND role!='admin'").run(name||null,phone||null,req.params.id);res.json({ok:true});
});
app.delete("/api/admin/users/:id",admin,(req,res)=>{
 if(Number(req.params.id)===req.session.user.id) return res.status(400).json({error:"You cannot delete your own administrator account here."});
 db.prepare("DELETE FROM users WHERE id=? AND role!='admin'").run(req.params.id);res.json({ok:true});
});

const sessionMiddleware = session({
 store:new SQLiteStore({db:"sessions.sqlite",dir:dataDir}), secret:process.env.SESSION_SECRET||"development-only-change-me",
 resave:false,saveUninitialized:false
});
io.use((socket,next)=>sessionMiddleware(socket.request,{},next));
io.use((socket,next)=>{if(socket.request.session?.user){socket.user=socket.request.session.user;next();}else next(new Error("Unauthorized"));});
io.on("connection",socket=>{socket.on("typing",()=>socket.broadcast.emit("typing",{name:socket.user.name}));});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
server.listen(PORT,()=>console.log(`IMMORTAL running at http://localhost:${PORT}`));
