package org.change.v2.abstractnet.click.sefl

import org.change.v2.abstractnet.generic.{ConfigParameter, ElementBuilder, GenericElement, Port}
import org.change.v2.analysis.expression.concrete._
import org.change.v2.analysis.processingmodels.instructions._
import org.change.v2.analysis.processingmodels.{Instruction, LocationId}
import org.change.v2.util.conversion.RepresentationConversion._
import org.change.v2.util.canonicalnames._
import org.change.v2.analysis.memory.TagExp._
import org.change.v2.analysis.memory.Tag

/**
 * EtherIP encapsulation (RFC 3378).
 *
 * EtherIPEncap(SRC, DST) puts an EtherIP header (version 3) and an outer IPv4
 * header (proto 97) in front of the Ethernet frame that starts at the L2 tag:
 *
 *   [outer IPv4][EtherIP][Ethernet (optionally 802.1Q)][inner IPv4]...
 *
 * Afterwards L3 points to the outer IPv4 header and L4 to the EtherIP header.
 * The L2 tag is removed because the frame is now payload; put an outer
 * Ethernet header on with EtherEncap when the packet leaves on a wire.
 *
 * The outer IPLength is symbolic: lengths are not part of what is verified.
 */
class EtherIPEncap(name: String,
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
      CreateTag("L3", Tag("L2") - (EtherIPHeaderLength + 160)),
      CreateTag("L4", L3Tag + 160),

      Allocate(IPVersion, 4),
      Assign(IPVersion, ConstantValue(4)),
      Allocate(IPHeaderLength, 4),
      Assign(IPHeaderLength, ConstantValue(20)),
      Allocate(IPLength, 16),
      Assign(IPLength, SymbolicValue()),
      Allocate(IPID, 16),
      Assign(IPID, SymbolicValue()),
      Allocate(TTL, 8),
      Assign(TTL, ConstantValue(64)),
      Allocate(Proto, 8),
      Assign(Proto, ConstantValue(EtherIPProto)),
      Allocate(HeaderChecksum, 16),
      Assign(HeaderChecksum, SymbolicValue()),
      Allocate(IPSrc, 32),
      Assign(IPSrc, ConstantValue(ipToNumber(configParams(0).value))),
      Allocate(IPDst, 32),
      Assign(IPDst, ConstantValue(ipToNumber(configParams(1).value))),

      Allocate(EtherIPVersion, 4),
      Assign(EtherIPVersion, ConstantValue(EtherIPHeaderVersion)),
      Allocate(EtherIPReserved, 12),
      Assign(EtherIPReserved, ConstantValue(0)),

      DestroyTag("L2"),
      Forward(outputPortName(0))
    )
  )
}

class EtherIPEncapElementBuilder(name: String, elementType: String)
  extends ElementBuilder(name, elementType) {

  addInputPort(Port())
  addOutputPort(Port())

  override def buildElement: GenericElement = {
    new EtherIPEncap(name, elementType, getInputPorts, getOutputPorts, getConfigParameters)
  }
}

object EtherIPEncap {
  private var unnamedCount = 0

  private val genericElementName = "etheripencap"

  private def increment {
    unnamedCount += 1
  }

  def getBuilder(name: String): EtherIPEncapElementBuilder = {
    increment ; new EtherIPEncapElementBuilder(name, "EtherIPEncap")
  }

  def getBuilder: EtherIPEncapElementBuilder =
    getBuilder(s"$genericElementName-$unnamedCount")
}
