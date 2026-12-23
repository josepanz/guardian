import { Module } from "@nestjs/common";
import { AttributeDefinitionsService } from "./attribute-definitions.service";
import { AttributesService } from "./attributes.service";

@Module({
  providers: [AttributesService, AttributeDefinitionsService],
  exports: [AttributesService, AttributeDefinitionsService],
})
export class AttributesModule {}
