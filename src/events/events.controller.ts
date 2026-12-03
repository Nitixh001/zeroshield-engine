import {
  Body,
  Controller,
  ForbiddenException,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { TenantGuard, TenantRequest } from '../auth/tenant.guard';
import { CorrelationService } from '../correlation/correlation.service';
import { CreateEventDto } from './dto/create-event.dto';

@Controller('events')
@UseGuards(TenantGuard)
export class EventsController {
  constructor(private readonly correlation: CorrelationService) {}

  @Post()
  @HttpCode(HttpStatus.OK)
  async ingest(@Req() req: TenantRequest, @Body() dto: CreateEventDto) {
    if (dto.tenant_id !== req.tenantId) {
      throw new ForbiddenException(
        `Tenant mismatch: caller authenticated as "${req.tenantId}" cannot ingest events for "${dto.tenant_id}"`,
      );
    }
    return this.correlation.ingestEvent(dto);
  }
}
