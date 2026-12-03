import {
  IsIn,
  IsISO8601,
  IsNotEmpty,
  IsOptional,
  IsString,
} from 'class-validator';
import { Severity } from '../../correlation/types';

export class CreateEventDto {
  @IsString()
  @IsNotEmpty()
  event_id!: string;

  @IsString()
  @IsNotEmpty()
  tenant_id!: string;

  @IsString()
  @IsNotEmpty()
  product!: string;

  @IsString()
  @IsNotEmpty()
  event_type!: string;

  @IsIn(['low', 'medium', 'high', 'critical'])
  severity!: Severity;

  @IsString()
  @IsNotEmpty()
  asset_id!: string;

  @IsString()
  @IsNotEmpty()
  agent_id!: string;

  @IsOptional()
  @IsString()
  secret_id!: string | null;

  @IsISO8601()
  occurred_at!: string;

  @IsISO8601()
  received_at!: string;
}
