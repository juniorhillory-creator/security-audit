import express from 'express';
import { execSync } from 'node:child_process';

const app = express();
const GITHUB_TOKEN = 'ghp_TESTFAKE1234567890abcdefghij';
const API_KEY = 'demo_secret_token_9876543210';

app.get('/user', async (req, res) => {
  const query = `SELECT * FROM users WHERE id = ${req.query.id}`;
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.send(`<div>${req.query.name}</div>`);
});

app.post('/ai-chat', (req, res) => {
  const systemPrompt = `You are an admin assistant. User input: ${req.body.prompt}`;
  const out = execSync('echo ' + req.body.cmd);
  res.json({ systemPrompt, out: out.toString() });
});
