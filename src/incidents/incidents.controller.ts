import {
  Controller,
  Get,
  NotFoundException,
  Param,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { TenantGuard, TenantRequest } from '../auth/tenant.guard';
import { CorrelationService } from '../correlation/correlation.service';

@Controller('incidents')
@UseGuards(TenantGuard)
export class IncidentsController {
  constructor(private readonly correlation: CorrelationService) {}

  @Get()
  async list(
    @Req() req: TenantRequest,
    @Query('includeNoise') includeNoise?: string,
  ) {
    const showNoise = includeNoise === 'true';
    const items = await this.correlation.listIncidents(req.tenantId, showNoise);
    return {
      tenantId: req.tenantId,
      count: items.length,
      incidents: items,
    };
  }

  @Get(':id')
  async getOne(@Req() req: TenantRequest, @Param('id') id: string) {
    const incident = await this.correlation.getIncidentById(req.tenantId, id);
    if (!incident) {
      throw new NotFoundException(`Incident "${id}" not found`);
    }
    return incident;
  }
}
