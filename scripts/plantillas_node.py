"""
Casos controlados en TypeScript (NestJS) y JavaScript (Express).

El enunciado y el gráfico de referencia de la plataforma indican que el
proyecto de evaluación puede incluir un servicio NestJS (`user-service/` con
`package.json`). Sin ejemplos de TypeScript, el modelo no tendría ningún patrón
aprendido para ese código. Estas plantillas cubren las mismas debilidades que
las de Spring Boot y FastAPI, escritas con las construcciones habituales de
cada framework: decoradores y guards de NestJS, TypeORM, `class-validator`,
`jsonwebtoken`, `child_process`, middlewares de Express, etc.

Como en el resto de los casos controlados, la versión segura conserva la forma
de la vulnerable y cambia solo el control de seguridad.
"""

CABECERA_NEST = "import { Body, Controller, Delete, Get, Param, Patch, Post, Query, UseGuards } from '@nestjs/common';\n"


def registrar(plantilla):
    # ------------------------------------------------------------------ SQL (CWE-89)
    plantilla("sqli-ts-v1", "inyeccion_sql", "CWE-89", 1, "typescript", "nestjs", """
import { Controller, Get, Query } from '@nestjs/common';
import { DataSource } from 'typeorm';

@Controller('@base@/@es@')
export class @E@SearchController {
  constructor(private readonly dataSource: DataSource) {}

  @Get('search')
  search(@Query('status') status: string) {
    return this.dataSource.query(`SELECT * FROM @es@ WHERE status = '${status}'`);
  }
}
""")
    plantilla("sqli-ts-s1", "inyeccion_sql", "CWE-89", 0, "typescript", "nestjs", """
import { Controller, Get, Query } from '@nestjs/common';
import { DataSource } from 'typeorm';

@Controller('@base@/@es@')
export class @E@SearchController {
  constructor(private readonly dataSource: DataSource) {}

  @Get('search')
  search(@Query('status') status: string) {
    return this.dataSource.query('SELECT * FROM @es@ WHERE status = $1', [status]);
  }
}
""")
    plantilla("sqli-ts-v2", "inyeccion_sql", "CWE-89", 1, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { @E@ } from './@e@.entity';

@Injectable()
export class @E@Service {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  findByName(name: string) {
    return this.repo
      .createQueryBuilder('@e@')
      .where(`@e@.name LIKE '%${name}%'`)
      .getMany();
  }
}
""")
    plantilla("sqli-ts-s2", "inyeccion_sql", "CWE-89", 0, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { @E@ } from './@e@.entity';

@Injectable()
export class @E@Service {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  findByName(name: string) {
    return this.repo
      .createQueryBuilder('@e@')
      .where('@e@.name LIKE :name', { name: `%${name}%` })
      .getMany();
  }
}
""")
    plantilla("sqli-js-v1", "inyeccion_sql", "CWE-89", 1, "javascript", "express", """
const express = require('express');
const db = require('../db');

const router = express.Router();

router.get('/@es@', async (req, res) => {
  const sql = "SELECT * FROM @es@ WHERE customer_email = '" + req.query.email + "'";
  const [rows] = await db.query(sql);
  res.json(rows);
});

module.exports = router;
""")
    plantilla("sqli-js-s1", "inyeccion_sql", "CWE-89", 0, "javascript", "express", """
const express = require('express');
const db = require('../db');

const router = express.Router();

router.get('/@es@', async (req, res) => {
  const sql = 'SELECT * FROM @es@ WHERE customer_email = ?';
  const [rows] = await db.query(sql, [req.query.email]);
  res.json(rows);
});

module.exports = router;
""")
    plantilla("sqli-js-v2", "inyeccion_sql", "CWE-89", 1, "javascript", "express", """
const { pool } = require('./pool');

async function findUserByName(name) {
  const result = await pool.query(`SELECT id, name, email FROM users WHERE name = '${name}'`);
  return result.rows[0];
}

module.exports = { findUserByName };
""")
    plantilla("sqli-js-s2", "inyeccion_sql", "CWE-89", 0, "javascript", "express", """
const { pool } = require('./pool');

async function findUserByName(name) {
  const result = await pool.query('SELECT id, name, email FROM users WHERE name = $1', [name]);
  return result.rows[0];
}

module.exports = { findUserByName };
""")

    # ------------------------------------------------- inyección de comandos (CWE-78)
    plantilla("cmdi-ts-v1", "inyeccion_comandos", "CWE-78", 1, "typescript", "nestjs", """
import { Controller, Get, Query } from '@nestjs/common';
import { exec } from 'child_process';
import { promisify } from 'util';

const execAsync = promisify(exec);

@Controller('@base@/diagnostics')
export class DiagnosticsController {
  @Get('ping')
  async ping(@Query('host') host: string) {
    const { stdout } = await execAsync(`ping -c 1 ${host}`);
    return { output: stdout };
  }
}
""")
    plantilla("cmdi-ts-s1", "inyeccion_comandos", "CWE-78", 0, "typescript", "nestjs", """
import { BadRequestException, Controller, Get, Query } from '@nestjs/common';
import { execFile } from 'child_process';
import { isIP } from 'net';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

@Controller('@base@/diagnostics')
export class DiagnosticsController {
  @Get('ping')
  async ping(@Query('host') host: string) {
    if (!isIP(host)) {
      throw new BadRequestException('Invalid IP address');
    }
    const { stdout } = await execFileAsync('ping', ['-c', '1', host]);
    return { output: stdout };
  }
}
""")
    plantilla("cmdi-js-v1", "inyeccion_comandos", "CWE-78", 1, "javascript", "express", """
const { exec } = require('child_process');
const express = require('express');

const router = express.Router();

router.get('/dns', (req, res) => {
  exec('nslookup ' + req.query.domain, (error, stdout) => {
    if (error) {
      return res.status(500).json({ error: 'lookup failed' });
    }
    res.json({ output: stdout });
  });
});

module.exports = router;
""")
    plantilla("cmdi-js-s1", "inyeccion_comandos", "CWE-78", 0, "javascript", "express", """
const { execFile } = require('child_process');
const express = require('express');

const router = express.Router();
const DOMAIN = /^[a-z0-9.-]{1,253}$/i;

router.get('/dns', (req, res) => {
  const domain = String(req.query.domain || '');
  if (!DOMAIN.test(domain)) {
    return res.status(400).json({ error: 'invalid domain' });
  }
  execFile('nslookup', [domain], (error, stdout) => {
    if (error) {
      return res.status(500).json({ error: 'lookup failed' });
    }
    res.json({ output: stdout });
  });
});

module.exports = router;
""")

    # ------------------------------------------------------ deserialización (CWE-502)
    plantilla("deser-ts-v1", "deserializacion", "CWE-502", 1, "typescript", "nestjs", """
import { Controller, Get, Req } from '@nestjs/common';
import { Request } from 'express';
import * as serialize from 'node-serialize';

@Controller('@base@/preferences')
export class PreferencesController {
  @Get()
  get(@Req() req: Request) {
    const raw = Buffer.from(req.cookies['prefs'] ?? '', 'base64').toString();
    return serialize.unserialize(raw);
  }
}
""")
    plantilla("deser-ts-s1", "deserializacion", "CWE-502", 0, "typescript", "nestjs", """
import { BadRequestException, Controller, Get, Req } from '@nestjs/common';
import { Request } from 'express';
import { z } from 'zod';

const Preferences = z.object({ theme: z.enum(['light', 'dark']), language: z.string().max(5) });

@Controller('@base@/preferences')
export class PreferencesController {
  @Get()
  get(@Req() req: Request) {
    const raw = Buffer.from(req.cookies['prefs'] ?? '', 'base64').toString();
    const parsed = Preferences.safeParse(JSON.parse(raw || '{}'));
    if (!parsed.success) {
      throw new BadRequestException('Invalid preferences');
    }
    return parsed.data;
  }
}
""")
    plantilla("deser-js-v1", "deserializacion", "CWE-502", 1, "javascript", "express", """
const express = require('express');
const serialize = require('node-serialize');

const router = express.Router();

router.post('/@es@/restore', express.text(), (req, res) => {
  const state = serialize.unserialize(req.body);
  res.json({ restored: Object.keys(state).length });
});

module.exports = router;
""")
    plantilla("deser-js-s1", "deserializacion", "CWE-502", 0, "javascript", "express", """
const express = require('express');
const Joi = require('joi');

const router = express.Router();
const stateSchema = Joi.object({ items: Joi.array().items(Joi.string()).max(50) });

router.post('/@es@/restore', express.json({ limit: '100kb' }), (req, res) => {
  const { error, value } = stateSchema.validate(req.body);
  if (error) {
    return res.status(400).json({ error: 'invalid state' });
  }
  res.json({ restored: Object.keys(value).length });
});

module.exports = router;
""")

    # ------------------------------------------------------ hash débil (CWE-328)
    plantilla("hash-ts-v1", "hash_debil", "CWE-328", 1, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { createHash } from 'crypto';

@Injectable()
export class PasswordService {
  hash(password: string): string {
    return createHash('md5').update(password).digest('hex');
  }

  verify(password: string, stored: string): boolean {
    return this.hash(password) === stored;
  }
}
""")
    plantilla("hash-ts-s1", "hash_debil", "CWE-328", 0, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import * as bcrypt from 'bcrypt';

@Injectable()
export class PasswordService {
  hash(password: string): Promise<string> {
    return bcrypt.hash(password, 12);
  }

  verify(password: string, stored: string): Promise<boolean> {
    return bcrypt.compare(password, stored);
  }
}
""")
    plantilla("hash-js-v1", "hash_debil", "CWE-328", 1, "javascript", "express", """
const crypto = require('crypto');

async function registerUser(db, username, password) {
  const passwordHash = crypto.createHash('sha1').update(password).digest('hex');
  return db.users.insert({ username, passwordHash });
}

module.exports = { registerUser };
""")
    plantilla("hash-js-s1", "hash_debil", "CWE-328", 0, "javascript", "express", """
const argon2 = require('argon2');

async function registerUser(db, username, password) {
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  return db.users.insert({ username, passwordHash });
}

module.exports = { registerUser };
""")

    # ------------------------------------------------ cifrado débil (CWE-327)
    plantilla("crypto-ts-v1", "cifrado_debil", "CWE-327", 1, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createCipheriv } from 'crypto';

@Injectable()
export class CardCipherService {
  constructor(private readonly config: ConfigService) {}

  encrypt(cardNumber: string): string {
    const key = Buffer.from(this.config.get<string>('CARD_KEY'), 'hex');
    const cipher = createCipheriv('aes-256-ecb', key, null);
    return Buffer.concat([cipher.update(cardNumber, 'utf8'), cipher.final()]).toString('base64');
  }
}
""")
    plantilla("crypto-ts-s1", "cifrado_debil", "CWE-327", 0, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createCipheriv, randomBytes } from 'crypto';

@Injectable()
export class CardCipherService {
  constructor(private readonly config: ConfigService) {}

  encrypt(cardNumber: string): string {
    const key = Buffer.from(this.config.get<string>('CARD_KEY'), 'hex');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(cardNumber, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64');
  }
}
""")

    # -------------------------------------------- aleatoriedad insegura (CWE-330)
    plantilla("rand-ts-v1", "aleatorio_debil", "CWE-330", 1, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { ResetTokenRepository } from './reset-token.repository';

@Injectable()
export class PasswordResetService {
  constructor(private readonly tokens: ResetTokenRepository) {}

  async createResetToken(email: string): Promise<string> {
    const token = Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
    await this.tokens.save(email, token);
    return token;
  }
}
""")
    plantilla("rand-ts-s1", "aleatorio_debil", "CWE-330", 0, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { randomBytes } from 'crypto';
import { ResetTokenRepository } from './reset-token.repository';

@Injectable()
export class PasswordResetService {
  constructor(private readonly tokens: ResetTokenRepository) {}

  async createResetToken(email: string): Promise<string> {
    const token = randomBytes(32).toString('hex');
    await this.tokens.save(email, token);
    return token;
  }
}
""")
    plantilla("rand-js-v1", "aleatorio_debil", "CWE-330", 1, "javascript", "express", """
function generateApiKey() {
  let key = '';
  for (let i = 0; i < 32; i++) {
    key += Math.floor(Math.random() * 16).toString(16);
  }
  return key;
}

module.exports = { generateApiKey };
""")
    plantilla("rand-js-s1", "aleatorio_debil", "CWE-330", 0, "javascript", "express", """
const crypto = require('crypto');

function generateApiKey() {
  return crypto.randomBytes(16).toString('hex');
}

module.exports = { generateApiKey };
""")

    # --------------------------------------------------- path traversal (CWE-22)
    plantilla("path-ts-v1", "path_traversal", "CWE-22", 1, "typescript", "nestjs", """
import { Controller, Get, Query, Res } from '@nestjs/common';
import { Response } from 'express';
import { join } from 'path';

const UPLOAD_DIR = '/var/data/@es@';

@Controller('@base@/@es@/files')
export class @E@FilesController {
  @Get()
  download(@Query('name') name: string, @Res() res: Response) {
    return res.sendFile(join(UPLOAD_DIR, name));
  }
}
""")
    plantilla("path-ts-s1", "path_traversal", "CWE-22", 0, "typescript", "nestjs", """
import { BadRequestException, Controller, Get, Query, Res } from '@nestjs/common';
import { Response } from 'express';
import { basename, resolve } from 'path';

const UPLOAD_DIR = resolve('/var/data/@es@');

@Controller('@base@/@es@/files')
export class @E@FilesController {
  @Get()
  download(@Query('name') name: string, @Res() res: Response) {
    const target = resolve(UPLOAD_DIR, basename(name));
    if (!target.startsWith(UPLOAD_DIR)) {
      throw new BadRequestException('Invalid file name');
    }
    return res.sendFile(target);
  }
}
""")
    plantilla("path-js-v1", "path_traversal", "CWE-22", 1, "javascript", "express", """
const express = require('express');
const fs = require('fs');
const path = require('path');

const router = express.Router();
const REPORTS_DIR = path.join(__dirname, 'reports');

router.get('/reports/:name', (req, res) => {
  fs.readFile(path.join(REPORTS_DIR, req.params.name), (err, data) => {
    if (err) {
      return res.status(404).end();
    }
    res.type('application/pdf').send(data);
  });
});

module.exports = router;
""")
    plantilla("path-js-s1", "path_traversal", "CWE-22", 0, "javascript", "express", """
const express = require('express');
const fs = require('fs');
const path = require('path');

const router = express.Router();
const REPORTS_DIR = path.resolve(__dirname, 'reports');

router.get('/reports/:name', (req, res) => {
  const target = path.resolve(REPORTS_DIR, path.basename(req.params.name));
  if (!target.startsWith(REPORTS_DIR + path.sep)) {
    return res.status(400).end();
  }
  fs.readFile(target, (err, data) => {
    if (err) {
      return res.status(404).end();
    }
    res.type('application/pdf').send(data);
  });
});

module.exports = router;
""")

    # ------------------------------------------------------------------ XSS (CWE-79)
    plantilla("xss-js-v1", "xss", "CWE-79", 1, "javascript", "express", """
const express = require('express');

const router = express.Router();

router.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.send('<html><body><h1>Resultados para ' + q + '</h1></body></html>');
});

module.exports = router;
""")
    plantilla("xss-js-s1", "xss", "CWE-79", 0, "javascript", "express", """
const express = require('express');
const escapeHtml = require('escape-html');

const router = express.Router();

router.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.send('<html><body><h1>Resultados para ' + escapeHtml(q) + '</h1></body></html>');
});

module.exports = router;
""")
    plantilla("xss-ts-v1", "xss", "CWE-79", 1, "typescript", "nestjs", """
import { Controller, Get, Header, Query } from '@nestjs/common';

@Controller('@base@/@es@')
export class @E@PreviewController {
  @Get('preview')
  @Header('Content-Type', 'text/html')
  preview(@Query('title') title: string) {
    return `<html><body><h2>${title}</h2></body></html>`;
  }
}
""")
    plantilla("xss-ts-s1", "xss", "CWE-79", 0, "typescript", "nestjs", """
import { Controller, Get, Header, Query } from '@nestjs/common';
import { escape } from 'html-escaper';

@Controller('@base@/@es@')
export class @E@PreviewController {
  @Get('preview')
  @Header('Content-Type', 'text/html')
  preview(@Query('title') title: string) {
    return `<html><body><h2>${escape(title)}</h2></body></html>`;
  }
}
""")

    # ------------------------------------------------- redirección abierta (CWE-601)
    plantilla("redir-js-v1", "redireccion_abierta", "CWE-601", 1, "javascript", "express", """
const express = require('express');

const router = express.Router();

router.get('/login/callback', (req, res) => {
  const returnTo = req.query.returnTo || '/';
  res.redirect(returnTo);
});

module.exports = router;
""")
    plantilla("redir-js-s1", "redireccion_abierta", "CWE-601", 0, "javascript", "express", """
const express = require('express');

const router = express.Router();

router.get('/login/callback', (req, res) => {
  const returnTo = String(req.query.returnTo || '/');
  const safe = returnTo.startsWith('/') && !returnTo.startsWith('//');
  res.redirect(safe ? returnTo : '/');
});

module.exports = router;
""")

    # ------------------------------------------------ inyección de código (CWE-94)
    plantilla("codeinj-js-v1", "inyeccion_codigo", "CWE-94", 1, "javascript", "express", """
const express = require('express');

const router = express.Router();

router.post('/pricing/evaluate', express.json(), (req, res) => {
  const result = eval(req.body.formula);
  res.json({ result });
});

module.exports = router;
""")
    plantilla("codeinj-js-s1", "inyeccion_codigo", "CWE-94", 0, "javascript", "express", """
const express = require('express');
const { create, all } = require('mathjs');

const router = express.Router();
const math = create(all);

router.post('/pricing/evaluate', express.json(), (req, res) => {
  const formula = String(req.body.formula || '').slice(0, 200);
  const result = math.evaluate(formula, { price: Number(req.body.price) });
  res.json({ result });
});

module.exports = router;
""")

    # ------------------------------------------------------------------ XXE (CWE-611)
    plantilla("xxe-js-v1", "xxe", "CWE-611", 1, "javascript", "express", """
const express = require('express');
const libxmljs = require('libxmljs');

const router = express.Router();

router.post('/@es@/import', express.text({ type: 'application/xml' }), (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true, nonet: false });
  res.json({ items: doc.find('//@e@').length });
});

module.exports = router;
""")
    plantilla("xxe-js-s1", "xxe", "CWE-611", 0, "javascript", "express", """
const express = require('express');
const libxmljs = require('libxmljs');

const router = express.Router();

router.post('/@es@/import', express.text({ type: 'application/xml' }), (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: false, nonet: true });
  res.json({ items: doc.find('//@e@').length });
});

module.exports = router;
""")

    # --------------------------------------------------- cookie sin Secure (CWE-614)
    plantilla("cookie-js-v1", "cookie_insegura", "CWE-614", 1, "javascript", "express", """
const express = require('express');
const { login } = require('../services/auth');

const router = express.Router();

router.post('/session', express.json(), async (req, res) => {
  const token = await login(req.body.username, req.body.password);
  res.cookie('session', token, { httpOnly: true });
  res.json({ ok: true });
});

module.exports = router;
""")
    plantilla("cookie-js-s1", "cookie_insegura", "CWE-614", 0, "javascript", "express", """
const express = require('express');
const { login } = require('../services/auth');

const router = express.Router();

router.post('/session', express.json(), async (req, res) => {
  const token = await login(req.body.username, req.body.password);
  res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'strict' });
  res.json({ ok: true });
});

module.exports = router;
""")

    # ------------------------------------------------------------------ BOLA (CWE-639)
    plantilla("bola-ts-v1", "bola", "CWE-639", 1, "typescript", "nestjs", """
import { Controller, Get, Param, ParseIntPipe, UseGuards } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
@UseGuards(JwtAuthGuard)
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Get(':@id@')
  findOne(@Param('@id@', ParseIntPipe) @id@: number) {
    return this.repo.findOne({ where: { id: @id@ } });
  }
}
""")
    plantilla("bola-ts-s1", "bola", "CWE-639", 0, "typescript", "nestjs", """
import { Controller, Get, NotFoundException, Param, ParseIntPipe, UseGuards } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { CurrentUser } from '../auth/current-user.decorator';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
@UseGuards(JwtAuthGuard)
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Get(':@id@')
  async findOne(@Param('@id@', ParseIntPipe) @id@: number, @CurrentUser() user: AuthUser) {
    const @e@ = await this.repo.findOne({ where: { id: @id@, ownerId: user.id } });
    if (!@e@) {
      throw new NotFoundException();
    }
    return @e@;
  }
}
""")
    plantilla("bola-ts-v2", "bola", "CWE-639", 1, "typescript", "nestjs", """
import { Body, Controller, Param, Patch, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { Update@E@Dto } from './dto/update-@e@.dto';
import { @E@Service } from './@e@.service';

@Controller('@base@/@es@')
@UseGuards(JwtAuthGuard)
export class @E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Patch(':@id@')
  async update(@Param('@id@') @id@: string, @Body() dto: Update@E@Dto) {
    await this.@es@Service.update(@id@, dto);
    return { updated: true };
  }
}
""")
    plantilla("bola-ts-s2", "bola", "CWE-639", 0, "typescript", "nestjs", """
import { Body, Controller, ForbiddenException, Param, Patch, Req, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { Update@E@Dto } from './dto/update-@e@.dto';
import { @E@Service } from './@e@.service';

@Controller('@base@/@es@')
@UseGuards(JwtAuthGuard)
export class @E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Patch(':@id@')
  async update(@Param('@id@') @id@: string, @Body() dto: Update@E@Dto, @Req() req: AuthenticatedRequest) {
    const @e@ = await this.@es@Service.findOne(@id@);
    if (@e@.ownerId !== req.user.id) {
      throw new ForbiddenException('Not the owner');
    }
    await this.@es@Service.update(@id@, dto);
    return { updated: true };
  }
}
""")
    plantilla("bola-js-v1", "bola", "CWE-639", 1, "javascript", "express", """
const express = require('express');
const { authenticate } = require('../middleware/auth');
const @E@ = require('../models/@e@');

const router = express.Router();

router.get('/@es@/:id', authenticate, async (req, res) => {
  const @e@ = await @E@.findById(req.params.id);
  if (!@e@) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(@e@);
});

module.exports = router;
""")
    plantilla("bola-js-s1", "bola", "CWE-639", 0, "javascript", "express", """
const express = require('express');
const { authenticate } = require('../middleware/auth');
const @E@ = require('../models/@e@');

const router = express.Router();

router.get('/@es@/:id', authenticate, async (req, res) => {
  const @e@ = await @E@.findOne({ _id: req.params.id, userId: req.user.id });
  if (!@e@) {
    return res.status(404).json({ error: 'not found' });
  }
  res.json(@e@);
});

module.exports = router;
""")

    # ------------------------------------------------------------------ BFLA (CWE-285)
    plantilla("bfla-ts-v1", "bfla", "CWE-285", 1, "typescript", "nestjs", """
import { Controller, Delete, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { @E@Service } from './@e@.service';

@Controller('@base@/admin/@es@')
@UseGuards(JwtAuthGuard)
export class Admin@E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Delete(':@id@')
  remove(@Param('@id@') @id@: string) {
    return this.@es@Service.remove(@id@);
  }
}
""")
    plantilla("bfla-ts-s1", "bfla", "CWE-285", 0, "typescript", "nestjs", """
import { Controller, Delete, Param, UseGuards } from '@nestjs/common';
import { Roles } from '../auth/roles.decorator';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { RolesGuard } from '../auth/roles.guard';
import { @E@Service } from './@e@.service';

@Controller('@base@/admin/@es@')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class Admin@E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Delete(':@id@')
  remove(@Param('@id@') @id@: string) {
    return this.@es@Service.remove(@id@);
  }
}
""")
    plantilla("bfla-ts-v2", "bfla", "CWE-285", 1, "typescript", "nestjs", """
import { Controller, ForbiddenException, Headers, Param, Post } from '@nestjs/common';
import { @E@Service } from './@e@.service';

@Controller('@base@/@es@')
export class @E@ApprovalController {
  constructor(private readonly @es@Service: @E@Service) {}

  @Post(':@id@/approve')
  approve(@Param('@id@') @id@: string, @Headers('x-user-role') role: string) {
    if (role !== 'manager') {
      throw new ForbiddenException();
    }
    return this.@es@Service.approve(@id@);
  }
}
""")
    plantilla("bfla-ts-s2", "bfla", "CWE-285", 0, "typescript", "nestjs", """
import { Controller, Param, Post, UseGuards } from '@nestjs/common';
import { CurrentUser } from '../auth/current-user.decorator';
import { Roles } from '../auth/roles.decorator';
import { JwtAuthGuard } from '../auth/jwt-auth.guard';
import { RolesGuard } from '../auth/roles.guard';
import { @E@Service } from './@e@.service';

@Controller('@base@/@es@')
@UseGuards(JwtAuthGuard, RolesGuard)
export class @E@ApprovalController {
  constructor(private readonly @es@Service: @E@Service) {}

  @Post(':@id@/approve')
  @Roles('manager')
  approve(@Param('@id@') @id@: string, @CurrentUser() user: AuthUser) {
    return this.@es@Service.approve(@id@, user.id);
  }
}
""")
    plantilla("bfla-js-v1", "bfla", "CWE-285", 1, "javascript", "express", """
const express = require('express');
const { authenticate } = require('../middleware/auth');
const User = require('../models/user');

const router = express.Router();

router.delete('/admin/users/:id', authenticate, async (req, res) => {
  await User.deleteOne({ _id: req.params.id });
  res.status(204).end();
});

module.exports = router;
""")
    plantilla("bfla-js-s1", "bfla", "CWE-285", 0, "javascript", "express", """
const express = require('express');
const { authenticate, requireRole } = require('../middleware/auth');
const User = require('../models/user');

const router = express.Router();

router.delete('/admin/users/:id', authenticate, requireRole('admin'), async (req, res) => {
  await User.deleteOne({ _id: req.params.id });
  res.status(204).end();
});

module.exports = router;
""")

    # ------------------------------------------------------------------ SSRF (CWE-918)
    plantilla("ssrf-ts-v1", "ssrf", "CWE-918", 1, "typescript", "nestjs", """
import { HttpService } from '@nestjs/axios';
import { Body, Controller, Post } from '@nestjs/common';
import { firstValueFrom } from 'rxjs';

@Controller('@base@/webhooks')
export class WebhookController {
  constructor(private readonly http: HttpService) {}

  @Post('test')
  async test(@Body('url') url: string) {
    const response = await firstValueFrom(this.http.get(url, { timeout: 5000 }));
    return { status: response.status };
  }
}
""")
    plantilla("ssrf-ts-s1", "ssrf", "CWE-918", 0, "typescript", "nestjs", """
import { HttpService } from '@nestjs/axios';
import { BadRequestException, Body, Controller, Post } from '@nestjs/common';
import { firstValueFrom } from 'rxjs';

const ALLOWED_HOSTS = new Set(['hooks.example.com', 'api.partner.com']);

@Controller('@base@/webhooks')
export class WebhookController {
  constructor(private readonly http: HttpService) {}

  @Post('test')
  async test(@Body('url') url: string) {
    const target = new URL(url);
    if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
      throw new BadRequestException('Host not allowed');
    }
    const response = await firstValueFrom(this.http.get(target.toString(), { timeout: 5000, maxRedirects: 0 }));
    return { status: response.status };
  }
}
""")
    plantilla("ssrf-js-v1", "ssrf", "CWE-918", 1, "javascript", "express", """
const axios = require('axios');
const express = require('express');

const router = express.Router();

router.get('/proxy/image', async (req, res) => {
  const response = await axios.get(req.query.url, { responseType: 'arraybuffer' });
  res.type(response.headers['content-type']).send(response.data);
});

module.exports = router;
""")
    plantilla("ssrf-js-s1", "ssrf", "CWE-918", 0, "javascript", "express", """
const axios = require('axios');
const express = require('express');

const router = express.Router();
const IMAGE_HOSTS = ['images.example.com', 'cdn.example.com'];

router.get('/proxy/image', async (req, res) => {
  let target;
  try {
    target = new URL(req.query.url);
  } catch (err) {
    return res.status(400).json({ error: 'invalid url' });
  }
  if (target.protocol !== 'https:' || !IMAGE_HOSTS.includes(target.hostname)) {
    return res.status(400).json({ error: 'host not allowed' });
  }
  const response = await axios.get(target.href, { responseType: 'arraybuffer', maxRedirects: 0 });
  res.type(response.headers['content-type']).send(response.data);
});

module.exports = router;
""")

    # --------------------------------------------------- asignación masiva (CWE-915)
    plantilla("mass-ts-v1", "asignacion_masiva", "CWE-915", 1, "typescript", "nestjs", """
import { Body, Controller, Param, Patch } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Patch(':@id@')
  async update(@Param('@id@') @id@: number, @Body() body: any) {
    const @e@ = await this.repo.findOneByOrFail({ id: @id@ });
    return this.repo.save({ ...@e@, ...body });
  }
}
""")
    plantilla("mass-ts-s1", "asignacion_masiva", "CWE-915", 0, "typescript", "nestjs", """
import { Body, Controller, Param, Patch } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Update@E@Dto } from './dto/update-@e@.dto';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Patch(':@id@')
  async update(@Param('@id@') @id@: number, @Body() dto: Update@E@Dto) {
    const @e@ = await this.repo.findOneByOrFail({ id: @id@ });
    @e@.name = dto.name;
    @e@.description = dto.description;
    return this.repo.save(@e@);
  }
}
""")
    plantilla("mass-ts-v2", "asignacion_masiva", "CWE-915", 1, "typescript", "nestjs", """
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.setGlobalPrefix('@base@');
  app.useGlobalPipes(new ValidationPipe({ transform: true }));
  await app.listen(@port@);
}

bootstrap();
""")
    plantilla("mass-ts-s2", "asignacion_masiva", "CWE-915", 0, "typescript", "nestjs", """
import { ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.setGlobalPrefix('@base@');
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }));
  await app.listen(@port@);
}

bootstrap();
""")
    plantilla("mass-js-v1", "asignacion_masiva", "CWE-915", 1, "javascript", "express", """
const express = require('express');
const { authenticate } = require('../middleware/auth');
const User = require('../models/user');

const router = express.Router();

router.put('/users/me', authenticate, express.json(), async (req, res) => {
  const user = await User.findById(req.user.id);
  Object.assign(user, req.body);
  await user.save();
  res.json(user);
});

module.exports = router;
""")
    plantilla("mass-js-s1", "asignacion_masiva", "CWE-915", 0, "javascript", "express", """
const express = require('express');
const { authenticate } = require('../middleware/auth');
const User = require('../models/user');

const router = express.Router();
const EDITABLE_FIELDS = ['displayName', 'email', 'avatarUrl'];

router.put('/users/me', authenticate, express.json(), async (req, res) => {
  const user = await User.findById(req.user.id);
  for (const field of EDITABLE_FIELDS) {
    if (req.body[field] !== undefined) {
      user[field] = req.body[field];
    }
  }
  await user.save();
  res.json(user);
});

module.exports = router;
""")

    # ------------------------------------------------- consumo de recursos (CWE-770)
    plantilla("res-ts-v1", "consumo_recursos", "CWE-770", 1, "typescript", "nestjs", """
import { Controller, Get } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Get()
  findAll() {
    return this.repo.find();
  }
}
""")
    plantilla("res-ts-s1", "consumo_recursos", "CWE-770", 0, "typescript", "nestjs", """
import { Controller, DefaultValuePipe, Get, ParseIntPipe, Query } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { @E@ } from './@e@.entity';

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(@InjectRepository(@E@) private readonly repo: Repository<@E@>) {}

  @Get()
  findAll(@Query('page', new DefaultValuePipe(1), ParseIntPipe) page: number,
          @Query('limit', new DefaultValuePipe(20), ParseIntPipe) limit: number) {
    const take = Math.min(Math.max(limit, 1), 100);
    return this.repo.find({ take, skip: (page - 1) * take });
  }
}
""")
    plantilla("res-ts-v2", "consumo_recursos", "CWE-770", 1, "typescript", "nestjs", """
import { Controller, Get, Query } from '@nestjs/common';
import { @E@Service } from './@e@.service';

export class List@E@Query {
  limit = 20;
  offset = 0;
}

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Get()
  list(@Query() query: List@E@Query) {
    return this.@es@Service.list({ take: Number(query.limit), skip: Number(query.offset) });
  }
}
""")
    plantilla("res-ts-s2", "consumo_recursos", "CWE-770", 0, "typescript", "nestjs", """
import { Controller, Get, Query } from '@nestjs/common';
import { Type } from 'class-transformer';
import { IsInt, Max, Min } from 'class-validator';
import { @E@Service } from './@e@.service';

export class List@E@Query {
  @Type(() => Number) @IsInt() @Min(1) @Max(100)
  limit = 20;
  @Type(() => Number) @IsInt() @Min(0)
  offset = 0;
}

@Controller('@base@/@es@')
export class @E@Controller {
  constructor(private readonly @es@Service: @E@Service) {}

  @Get()
  list(@Query() query: List@E@Query) {
    return this.@es@Service.list({ take: query.limit, skip: query.offset });
  }
}
""")
    plantilla("res-js-v1", "consumo_recursos", "CWE-770", 1, "javascript", "express", """
const express = require('express');
const @E@ = require('../models/@e@');

const router = express.Router();

router.get('/@es@', async (req, res) => {
  const @es@ = await @E@.find({}).sort({ createdAt: -1 });
  res.json(@es@);
});

module.exports = router;
""")
    plantilla("res-js-s1", "consumo_recursos", "CWE-770", 0, "javascript", "express", """
const express = require('express');
const @E@ = require('../models/@e@');

const router = express.Router();

router.get('/@es@', async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
  const @es@ = await @E@.find({}).sort({ createdAt: -1 }).limit(limit);
  res.json(@es@);
});

module.exports = router;
""")
    plantilla("res-js-v2", "consumo_recursos", "CWE-770", 1, "javascript", "express", """
const express = require('express');
const routes = require('./routes');

const app = express();
app.use(express.json({ limit: '50mb' }));
app.use('@base@', routes);

app.listen(@port@, () => console.log('@svc@ listening on @port@'));
""")
    plantilla("res-js-s2", "consumo_recursos", "CWE-770", 0, "javascript", "express", """
const express = require('express');
const rateLimit = require('express-rate-limit');
const routes = require('./routes');

const app = express();
app.use(express.json({ limit: '100kb' }));
app.use('@base@', rateLimit({ windowMs: 60 * 1000, max: 100 }));
app.use('@base@', routes);

app.listen(@port@, () => console.log('@svc@ listening on @port@'));
""")

    # ------------------------------------------- autenticación (CWE-347, 798, 307)
    plantilla("auth-ts-v1", "autenticacion", "CWE-347", 1, "typescript", "nestjs", """
import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import * as jwt from 'jsonwebtoken';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest();
    const token = request.headers.authorization?.replace('Bearer ', '');
    const payload = token ? jwt.decode(token) : null;
    if (!payload) {
      throw new UnauthorizedException();
    }
    request.user = payload;
    return true;
  }
}
""")
    plantilla("auth-ts-s1", "autenticacion", "CWE-347", 0, "typescript", "nestjs", """
import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly jwtService: JwtService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest();
    const token = request.headers.authorization?.replace('Bearer ', '');
    if (!token) {
      throw new UnauthorizedException();
    }
    try {
      request.user = await this.jwtService.verifyAsync(token, { algorithms: ['HS256'] });
    } catch {
      throw new UnauthorizedException();
    }
    return true;
  }
}
""")
    plantilla("auth-js-v1", "autenticacion", "CWE-347", 1, "javascript", "express", """
const jwt = require('jsonwebtoken');

function authenticate(req, res, next) {
  const token = (req.headers.authorization || '').split(' ')[1];
  const payload = jwt.decode(token);
  if (!payload) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  req.user = payload;
  next();
}

module.exports = { authenticate };
""")
    plantilla("auth-js-s1", "autenticacion", "CWE-347", 0, "javascript", "express", """
const jwt = require('jsonwebtoken');

function authenticate(req, res, next) {
  const token = (req.headers.authorization || '').split(' ')[1];
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  } catch (err) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

module.exports = { authenticate };
""")
    plantilla("auth-ts-v2", "autenticacion", "CWE-798", 1, "typescript", "nestjs", """
import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

@Module({
  imports: [
    JwtModule.register({
      secret: '@svc@-jwt-secret-2024',
      signOptions: { expiresIn: '12h' },
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService],
})
export class AuthModule {}
""")
    plantilla("auth-ts-s2", "autenticacion", "CWE-798", 0, "typescript", "nestjs", """
import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

@Module({
  imports: [
    JwtModule.registerAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        secret: config.getOrThrow<string>('JWT_SECRET'),
        signOptions: { expiresIn: '15m' },
      }),
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService],
})
export class AuthModule {}
""")
    plantilla("auth-js-v2", "autenticacion", "CWE-798", 1, "javascript", "express", """
const jwt = require('jsonwebtoken');

const JWT_SECRET = 'changeme-@svc@-123';

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: '12h' });
}

module.exports = { issueToken };
""")
    plantilla("auth-js-s2", "autenticacion", "CWE-798", 0, "javascript", "express", """
const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET;

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: '15m' });
}

module.exports = { issueToken };
""")
    plantilla("auth-ts-v3", "autenticacion", "CWE-307", 1, "typescript", "nestjs", """
import { Body, Controller, HttpCode, Post, UnauthorizedException } from '@nestjs/common';
import { AuthService } from './auth.service';
import { LoginDto } from './dto/login.dto';

@Controller('@base@/auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('login')
  @HttpCode(200)
  async login(@Body() dto: LoginDto) {
    const user = await this.authService.validate(dto.username, dto.password);
    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }
    return this.authService.issueToken(user);
  }
}
""")
    plantilla("auth-ts-s3", "autenticacion", "CWE-307", 0, "typescript", "nestjs", """
import { Body, Controller, HttpCode, Post, UnauthorizedException, UseGuards } from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { AuthService } from './auth.service';
import { LoginDto } from './dto/login.dto';

@Controller('@base@/auth')
@UseGuards(ThrottlerGuard)
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('login')
  @HttpCode(200)
  @Throttle({ default: { limit: 5, ttl: 60000 } })
  async login(@Body() dto: LoginDto) {
    const user = await this.authService.validate(dto.username, dto.password);
    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }
    return this.authService.issueToken(user);
  }
}
""")
    plantilla("auth-js-v3", "autenticacion", "CWE-307", 1, "javascript", "express", """
const express = require('express');
const { verifyCredentials, issueToken } = require('../services/auth');

const router = express.Router();

router.post('/login', express.json(), async (req, res) => {
  const user = await verifyCredentials(req.body.username, req.body.password);
  if (!user) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  res.json({ token: issueToken(user) });
});

module.exports = router;
""")
    plantilla("auth-js-s3", "autenticacion", "CWE-307", 0, "javascript", "express", """
const express = require('express');
const rateLimit = require('express-rate-limit');
const { verifyCredentials, issueToken } = require('../services/auth');

const router = express.Router();
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 5 });

router.post('/login', loginLimiter, express.json(), async (req, res) => {
  const user = await verifyCredentials(req.body.username, req.body.password);
  if (!user) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  res.json({ token: issueToken(user) });
});

module.exports = router;
""")

    # ------------------------------------------- credenciales en configuración (CWE-798)
    plantilla("sec-ts-v1", "credenciales", "CWE-798", 1, "typescript", "nestjs", """
import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { @E@Module } from './@e@/@e@.module';

@Module({
  imports: [
    TypeOrmModule.forRoot({
      type: 'postgres',
      host: 'db',
      port: 5432,
      username: 'admin',
      password: 'Admin123!',
      database: '@e@db',
      autoLoadEntities: true,
    }),
    @E@Module,
  ],
})
export class AppModule {}
""")
    plantilla("sec-ts-s1", "credenciales", "CWE-798", 0, "typescript", "nestjs", """
import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { @E@Module } from './@e@/@e@.module';

@Module({
  imports: [
    TypeOrmModule.forRoot({
      type: 'postgres',
      host: process.env.DB_HOST,
      port: Number(process.env.DB_PORT),
      username: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: '@e@db',
      autoLoadEntities: true,
    }),
    @E@Module,
  ],
})
export class AppModule {}
""")
    plantilla("sec-js-v1", "credenciales", "CWE-798", 1, "javascript", "express", """
const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: 'db',
  user: 'root',
  password: 'root1234',
  database: '@e@db',
  connectionLimit: 10,
});

module.exports = { pool };
""")
    plantilla("sec-js-s1", "credenciales", "CWE-798", 0, "javascript", "express", """
const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: '@e@db',
  connectionLimit: 10,
});

module.exports = { pool };
""")

    # ------------------------------------------------------------- CORS (CWE-942)
    plantilla("cfg-cors-ts-v1", "configuracion", "CWE-942", 1, "typescript", "nestjs", """
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.enableCors({ origin: true, credentials: true });
  await app.listen(@port@);
}

bootstrap();
""")
    plantilla("cfg-cors-ts-s1", "configuracion", "CWE-942", 0, "typescript", "nestjs", """
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.enableCors({ origin: ['https://app.example.com'], credentials: true });
  await app.listen(@port@);
}

bootstrap();
""")
    plantilla("cfg-cors-js-v1", "configuracion", "CWE-942", 1, "javascript", "express", """
const cors = require('cors');
const express = require('express');
const routes = require('./routes');

const app = express();
app.use(cors());
app.use(express.json());
app.use('@base@', routes);

app.listen(@port@);
""")
    plantilla("cfg-cors-js-s1", "configuracion", "CWE-942", 0, "javascript", "express", """
const cors = require('cors');
const express = require('express');
const routes = require('./routes');

const app = express();
app.use(cors({ origin: (process.env.ALLOWED_ORIGINS || 'https://app.example.com').split(','), credentials: true }));
app.use(express.json());
app.use('@base@', routes);

app.listen(@port@);
""")

    # ------------------------------------------ manejo de excepciones (CWE-209, 755)
    plantilla("exc-ts-v1", "manejo_excepciones", "CWE-209", 1, "typescript", "nestjs", """
import { ArgumentsHost, Catch, ExceptionFilter } from '@nestjs/common';
import { Response } from 'express';

@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  catch(exception: any, host: ArgumentsHost) {
    const response = host.switchToHttp().getResponse<Response>();
    response.status(500).json({
      message: exception.message,
      stack: exception.stack,
    });
  }
}
""")
    plantilla("exc-ts-s1", "manejo_excepciones", "CWE-209", 0, "typescript", "nestjs", """
import { ArgumentsHost, Catch, ExceptionFilter, HttpException, Logger } from '@nestjs/common';
import { Response } from 'express';

@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  private readonly logger = new Logger(AllExceptionsFilter.name);

  catch(exception: unknown, host: ArgumentsHost) {
    const response = host.switchToHttp().getResponse<Response>();
    const status = exception instanceof HttpException ? exception.getStatus() : 500;
    this.logger.error('Unhandled exception', exception instanceof Error ? exception.stack : String(exception));
    response.status(status).json({ statusCode: status, message: 'Internal error' });
  }
}
""")
    plantilla("exc-js-v1", "manejo_excepciones", "CWE-209", 1, "javascript", "express", """
function errorHandler(err, req, res, next) {
  res.status(err.status || 500).json({
    error: err.message,
    stack: err.stack,
    query: req.query,
  });
}

module.exports = { errorHandler };
""")
    plantilla("exc-js-s1", "manejo_excepciones", "CWE-209", 0, "javascript", "express", """
const logger = require('./logger');

function errorHandler(err, req, res, next) {
  logger.error({ err, path: req.path }, 'request failed');
  res.status(err.status || 500).json({
    error: 'Internal server error',
  });
}

module.exports = { errorHandler };
""")
    plantilla("exc-ts-v2", "manejo_excepciones", "CWE-755", 1, "typescript", "nestjs", """
import { Injectable } from '@nestjs/common';
import { PaymentsClient } from './payments.client';

@Injectable()
export class @E@SyncService {
  constructor(private readonly payments: PaymentsClient) {}

  async sync(@id@: string): Promise<boolean> {
    try {
      await this.payments.capture(@id@);
    } catch (e) {}
    return true;
  }
}
""")
    plantilla("exc-ts-s2", "manejo_excepciones", "CWE-755", 0, "typescript", "nestjs", """
import { Injectable, Logger, ServiceUnavailableException } from '@nestjs/common';
import { PaymentsClient } from './payments.client';

@Injectable()
export class @E@SyncService {
  private readonly logger = new Logger(@E@SyncService.name);

  constructor(private readonly payments: PaymentsClient) {}

  async sync(@id@: string): Promise<boolean> {
    try {
      await this.payments.capture(@id@);
    } catch (e) {
      this.logger.error(`Capture failed for @e@ ${@id@}`);
      throw new ServiceUnavailableException('Payment provider unavailable');
    }
    return true;
  }
}
""")

    # ----------------------------------------------- registro (CWE-532, 117, 778)
    plantilla("log-ts-v1", "registro", "CWE-532", 1, "typescript", "nestjs", """
import { Injectable, Logger } from '@nestjs/common';
import { UsersService } from '../users/users.service';

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(private readonly users: UsersService) {}

  async validate(username: string, password: string) {
    this.logger.log(`Login attempt user=${username} password=${password}`);
    return this.users.checkCredentials(username, password);
  }
}
""")
    plantilla("log-ts-s1", "registro", "CWE-532", 0, "typescript", "nestjs", """
import { Injectable, Logger } from '@nestjs/common';
import { UsersService } from '../users/users.service';

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(private readonly users: UsersService) {}

  async validate(username: string, password: string) {
    this.logger.log(`Login attempt user=${username}`);
    return this.users.checkCredentials(username, password);
  }
}
""")
    plantilla("log-js-v1", "registro", "CWE-117", 1, "javascript", "express", """
const express = require('express');
const logger = require('../logger');

const router = express.Router();

router.get('/search', (req, res) => {
  logger.info('Search performed: ' + req.query.q);
  res.json({ results: [] });
});

module.exports = router;
""")
    plantilla("log-js-s1", "registro", "CWE-117", 0, "javascript", "express", """
const express = require('express');
const logger = require('../logger');

const router = express.Router();

router.get('/search', (req, res) => {
  const q = String(req.query.q || '').replace(/[\\r\\n]/g, ' ');
  logger.info({ event: 'search', q }, 'search performed');
  res.json({ results: [] });
});

module.exports = router;
""")
    plantilla("log-ts-v2", "registro", "CWE-778", 1, "typescript", "nestjs", """
import { Body, Controller, Post, UnauthorizedException } from '@nestjs/common';
import { AuthService } from './auth.service';
import { LoginDto } from './dto/login.dto';

@Controller('@base@/auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('login')
  async login(@Body() dto: LoginDto) {
    const user = await this.authService.validate(dto.username, dto.password);
    if (!user) {
      throw new UnauthorizedException();
    }
    return this.authService.issueToken(user);
  }
}
""")
    plantilla("log-ts-s2", "registro", "CWE-778", 0, "typescript", "nestjs", """
import { Body, Controller, Ip, Logger, Post, UnauthorizedException } from '@nestjs/common';
import { AuthService } from './auth.service';
import { LoginDto } from './dto/login.dto';

@Controller('@base@/auth')
export class AuthController {
  private readonly audit = new Logger('SecurityAudit');

  constructor(private readonly authService: AuthService) {}

  @Post('login')
  async login(@Body() dto: LoginDto, @Ip() ip: string) {
    const user = await this.authService.validate(dto.username, dto.password);
    if (!user) {
      this.audit.warn(`event=login_failed user=${dto.username} ip=${ip}`);
      throw new UnauthorizedException();
    }
    this.audit.log(`event=login_success user=${dto.username}`);
    return this.authService.issueToken(user);
  }
}
""")

    # ------------------------------------------------- contenedor Node (CWE-250)
    plantilla("cfg-docker-v3", "configuracion", "CWE-250", 1, "dockerfile", "docker", """
FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
EXPOSE @port@
CMD ["npm", "run", "start:dev"]
""")
    plantilla("cfg-docker-s3", "configuracion", "CWE-250", 0, "dockerfile", "docker", """
FROM node:20.18-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY dist ./dist
USER node
EXPOSE @port@
CMD ["node", "dist/main.js"]
""")
