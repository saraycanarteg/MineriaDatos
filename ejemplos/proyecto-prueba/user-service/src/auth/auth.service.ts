import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { InjectRepository } from '@nestjs/typeorm';
import { createHash } from 'crypto';
import { Repository } from 'typeorm';
import { User } from '../users/user.entity';

@Injectable()
export class AuthService {
  constructor(
    @InjectRepository(User) private readonly users: Repository<User>,
    private readonly jwt: JwtService,
  ) {}

  private digest(password: string): string {
    return createHash('md5').update(password).digest('hex');
  }

  async register(email: string, password: string, fullName: string) {
    const user = this.users.create({ email, fullName, passwordHash: this.digest(password), role: 'customer' });
    await this.users.save(user);
    return { id: user.id, email: user.email };
  }

  async login(email: string, password: string) {
    const user = await this.users.findOne({ where: { email } });
    if (!user || user.passwordHash !== this.digest(password)) {
      throw new UnauthorizedException('Credenciales incorrectas');
    }
    return { accessToken: await this.jwt.signAsync({ sub: user.id, role: user.role }) };
  }
}
