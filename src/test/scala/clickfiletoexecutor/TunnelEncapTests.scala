package clickfiletoexecutor

import java.io.{File, PrintWriter}

import org.change.parser.clickfile.ClickToAbstractNetwork
import org.change.v2.analysis.expression.concrete.ConstantValue
import org.change.v2.analysis.memory.{Intable, State}
import org.change.v2.analysis.processingmodels.instructions._
import org.change.v2.executor.clickabstractnetwork.ClickExecutionContext
import org.change.v2.util.canonicalnames._
import org.change.v2.util.conversion.RepresentationConversion._
import org.scalatest.{FlatSpec, Matchers}

/**
 * Tunnel encapsulation as Mosaic builds it: a packet with an Ethernet header
 * is wrapped, sent through a classifier that only sees the outer header, and
 * unwrapped again.  The unwrapped packet must look exactly like the packet
 * that went in, so that the processing after the tunnel works unchanged.
 */
class TunnelEncapTests extends FlatSpec with Matchers {

  private val Local = "198.51.100.1"
  private val Remote = "203.0.113.1"

  /** `body` is wired between `src` and the `hit` / `miss` sinks. */
  private def run(body: String): ClickExecutionContext = {
    val click =
      s"""src :: FromDevice
         |hit :: ToDevice
         |miss :: ToDevice
         |$body
         |""".stripMargin
    val file = File.createTempFile("tunnel-encap", ".click")
    file.deleteOnExit()
    val writer = new PrintWriter(file)
    try writer.write(click) finally writer.close()

    var executor = ClickExecutionContext.fromSingle(
      ClickToAbstractNetwork.buildConfig(file.getAbsolutePath))
    while (!executor.isDone) executor = executor.execute()
    executor
  }

  private def reaching(ctx: ClickExecutionContext, sink: String): List[State] =
    ctx.stuckStates.filter(_.history.head.startsWith(sink))

  private def admits(state: State, field: Intable, value: Long): Boolean =
    ConstrainRaw(field, :==:(ConstantValue(value)))(state, false)._1.nonEmpty

  /** Tags of a packet that left a tester: Ethernet in front of IPv4 at 0. */
  private val untaggedTags = Map("L2" -> -112, "L3" -> 0, "L4" -> 160)

  private def tags(state: State): Map[String, Int] =
    state.memory.memTags.filterKeys(Set("L2", "L3", "L4")).toMap

  /** Wrap, check the outer header with `outer`, unwrap, then check the inner header. */
  private def roundTrip(prefix: String, encap: String, outer: String, decap: String): ClickExecutionContext =
    run(
      s"""src -> EtherEncap(2048, SYMBOLIC, SYMBOLIC) $prefix-> $encap -> EtherEncap(2048, SYMBOLIC, SYMBOLIC) -> oclf :: IPClassifier($outer, -)
         |oclf[0] -> EtherDecap -> $decap -> iclf :: IPClassifier(dst host 10.0.0.1 and tcp and dst tcp port 22, -)
         |oclf[1] -> miss
         |iclf[0] -> hit
         |iclf[1] -> miss
         |""".stripMargin)

  private def outerOf(proto: Int) = s"ip proto $proto and src host $Local and dst host $Remote"

  "EtherIP" should "carry the Ethernet frame and give back the same packet" in {
    val ctx = roundTrip("", s"EtherIPEncap($Local, $Remote)", outerOf(EtherIPProto), "EtherIPDecap")
    val hit = reaching(ctx, "hit")
    hit should have length 1
    tags(hit.head) shouldBe untaggedTags
    admits(hit.head, IPDst, ipToNumber("10.0.0.1")) shouldBe true
    admits(hit.head, IPDst, ipToNumber("10.0.0.2")) shouldBe false
    admits(hit.head, EtherType, EtherProtoIP) shouldBe true
  }

  it should "keep an 802.1Q tag of the inner frame" in {
    val ctx = run(
      s"""src -> EtherEncap(2048, SYMBOLIC, SYMBOLIC) -> VLANEncap(10) -> EtherIPEncap($Local, $Remote) -> EtherEncap(2048, SYMBOLIC, SYMBOLIC) -> EtherDecap -> EtherIPDecap -> iclf :: IPClassifier(vlantag 10 and dst host 10.0.0.1, -)
         |iclf[0] -> VLANDecap -> hit
         |iclf[1] -> miss
         |""".stripMargin)
    val hit = reaching(ctx, "hit")
    hit should have length 1
    tags(hit.head) shouldBe untaggedTags
  }

  "EtherIP over IPsec transport mode" should "show ESP outside and give back the same packet" in {
    val ctx = roundTrip(
      "", s"EtherIPEncap($Local, $Remote) -> IPsecESPEncap(256)", outerOf(ESPProto),
      "IPsecESPDecap -> EtherIPDecap")
    val hit = reaching(ctx, "hit")
    hit should have length 1
    tags(hit.head) shouldBe untaggedTags
    admits(hit.head, IPDst, ipToNumber("10.0.0.1")) shouldBe true
  }

  it should "not be taken for plain EtherIP" in {
    val ctx = roundTrip(
      "", s"EtherIPEncap($Local, $Remote) -> IPsecESPEncap(256)", outerOf(EtherIPProto),
      "IPsecESPDecap -> EtherIPDecap")
    reaching(ctx, "hit") shouldBe empty
    reaching(ctx, "miss") should not be empty
  }

  "EtherIPDecap" should "not accept a packet that is still protected by ESP" in {
    val ctx = roundTrip(
      "", s"EtherIPEncap($Local, $Remote) -> IPsecESPEncap(256)", outerOf(ESPProto), "EtherIPDecap")
    reaching(ctx, "hit") shouldBe empty
    // The packet got as far as the decap and stopped there.
    ctx.failedStates.exists(_.history.exists(_.toLowerCase.contains("etheripdecap"))) shouldBe true
  }

  "IPsec tunnel mode" should "carry the IPv4 packet and give it back after IPDecap(4)" in {
    val ctx = roundTrip(
      "-> EtherDecap ", s"IPEncap(4, $Local, $Remote) -> IPsecESPEncap(256)", outerOf(ESPProto),
      "IPsecESPDecap -> IPDecap(4) -> EtherEncap(2048, SYMBOLIC, SYMBOLIC)")
    val hit = reaching(ctx, "hit")
    hit should have length 1
    tags(hit.head) shouldBe untaggedTags
    admits(hit.head, TcpDst, 22) shouldBe true
    admits(hit.head, TcpDst, 23) shouldBe false
  }

  "ip proto in IPClassifier" should "constrain the protocol field" in {
    val ctx = run(
      """src -> cl :: IPClassifier(ip proto 50, -)
        |cl[0] -> hit
        |cl[1] -> miss
        |""".stripMargin)
    val hit = reaching(ctx, "hit")
    hit should have length 1
    admits(hit.head, Proto, ESPProto) shouldBe true
    admits(hit.head, Proto, TCPProto) shouldBe false
    admits(hit.head, IPVersion, 4) shouldBe true
  }
}
