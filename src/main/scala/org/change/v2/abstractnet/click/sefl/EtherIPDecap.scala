package org.change.v2.abstractnet.click.sefl

import org.change.v2.abstractnet.generic.{ConfigParameter, ElementBuilder, GenericElement, Port}
import org.change.v2.analysis.expression.concrete._
import org.change.v2.analysis.expression.concrete.nonprimitive._
import org.change.v2.analysis.processingmodels.instructions._
import org.change.v2.analysis.processingmodels.{Instruction, LocationId}
import org.change.v2.util.canonicalnames._
import org.change.v2.analysis.memory.TagExp._
import org.change.v2.analysis.memory.Tag

/**
 * EtherIP decapsulation (RFC 3378), the inverse of EtherIPEncap.
 *
 * Expects L3 at an outer IPv4 header with proto 97 followed by an EtherIP
 * header with version 3.  Both are removed and the tags point into the inner
 * Ethernet frame again: L2 at the frame, L3 at the inner IPv4 header (after
 * the 802.1Q tag when the frame carries one) and L4 after that.
 *
 * Whether the inner frame carries a VLAN tag is not checked: EtherIP itself
 * allows both, and which one is used is an agreement between the two ends.
 */
class EtherIPDecap(name: String,
                   elementType: String,
                   inputPorts: List[Port],
                   outputPorts: List[Port],
                   configParams: List[ConfigParameter])
  extends GenericElement(name,
    elementType,
    inputPorts,
    outputPorts,
    configParams) {

  override def instructions: Map[LocationId, Instruction] = Map(
    inputPortName(0) -> InstructionBlock(
      Constrain(Proto, :==:(ConstantValue(EtherIPProto))),
      Constrain(EtherIPVersion, :==:(ConstantValue(EtherIPHeaderVersion))),

      Deallocate(EtherIPVersion, 4),
      Deallocate(EtherIPReserved, 12),

      Deallocate(IPVersion, 4),
      Deallocate(IPHeaderLength, 4),
      Deallocate(IPLength, 16),
      Deallocate(IPID, 16),
      Deallocate(TTL, 8),
      Deallocate(Proto, 8),
      Deallocate(HeaderChecksum, 16),
      Deallocate(IPSrc, 32),
      Deallocate(IPDst, 32),

      CreateTag("L2", L3Tag + (160 + EtherIPHeaderLength)),
      If(Constrain(EtherType, :==:(ConstantValue(EtherProtoVLAN))),
        CreateTag("L3", Tag("L2") + 144),
        CreateTag("L3", Tag("L2") + 112)
      ),
      CreateTag("L4", L3Tag + 160),
      Forward(outputPortName(0))
    )
  )
}

class EtherIPDecapElementBuilder(name: String, elementType: String)
  extends ElementBuilder(name, elementType) {

  addInputPort(Port())
  addOutputPort(Port())

  override def buildElement: GenericElement = {
    new EtherIPDecap(name, elementType, getInputPorts, getOutputPorts, getConfigParameters)
  }
}

object EtherIPDecap {
  private var unnamedCount = 0

  private val genericElementName = "etheripdecap"

  private def increment {
    unnamedCount += 1
  }

  def getBuilder(name: String): EtherIPDecapElementBuilder = {
    increment ; new EtherIPDecapElementBuilder(name, "EtherIPDecap")
  }

  def getBuilder: EtherIPDecapElementBuilder =
    getBuilder(s"$genericElementName-$unnamedCount")
}
