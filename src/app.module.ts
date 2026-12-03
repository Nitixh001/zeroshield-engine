import { Module } from '@nestjs/common';
import { CorrelationService } from './correlation/correlation.service';
import { EventsController } from './events/events.controller';
import { IncidentsController } from './incidents/incidents.controller';
import { PrismaModule } from './prisma/prisma.module';

@Module({
  imports: [PrismaModule],
  controllers: [EventsController, IncidentsController],
  providers: [CorrelationService],
  exports: [CorrelationService],
})
export class AppModule {}
