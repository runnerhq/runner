import { Site } from "@/components/site";
export default function Home() {
  return (
    <Site home>
      <section className="hero">
        <div className="wrap landing">
          <div className="intro">
            <div className="eyebrow font-mono">Bring your own compute</div>
            <h1>
              Run builds and
              <br />
              tests on{" "}
              <span>
                your
                <br />
                hardware.
              </span>
            </h1>
            <p>
              Turn the computers and servers you already own into a private
              build and test network. No per-minute fees.
            </p>
            <div className="row">
              <a className="btn" href="/docs">
                Get started free
              </a>
              <a className="btn outline-btn" href="/pricing">
                View pricing
              </a>
            </div>
            <div className="note">
              Free for up to 5 devices. No credit card required.
            </div>
          </div>
          <div className="rack" aria-hidden="true">
            {[2, 1, 0].map((level) => (
              <div className={`layer level-${level}`} key={level}>
                <div className="slab">{level === 0 && <b>Runner</b>}</div>
                <div className="edge" />
                <div className="edge vents" />
              </div>
            ))}
          </div>
        </div>
      </section>
      <section className="platforms">
        <div className="wrap">
          <span>Runs on</span>
          {["Linux", "macOS", "Windows", "WSL2"].map((p) => (
            <strong key={p}>{p}</strong>
          ))}
        </div>
      </section>
      <section className="wrap section">
        <h2>How it works</h2>
        <div className="cols">
          {[
            [
              "Choose a computer",
              "Start on your laptop, a spare office PC, or a server you rent directly.",
            ],
            [
              "Connect your project",
              "Choose which projects can use the computer and how much of it they can use.",
            ],
            [
              "Run your tests",
              "Runner assigns work to an available device. Follow each job and read the results.",
            ],
          ].map(([title, text], index) => (
            <div key={title}>
              <span className="eyebrow font-mono">Step {index + 1}</span>
              <h3>{title}</h3>
              <p>{text}</p>
            </div>
          ))}
        </div>
        <a href="/product">Explore Runner</a>
      </section>
      <section className="wrap section">
        <h2>Start with what you have.</h2>
        <p>
          Work solo on up to five personal devices, or try the core features
          with a small team on five company computers. Larger organizations can
          manage access and review activity across teams.
        </p>
        <p>
          Windows works natively or with WSL2, which lets you run Linux inside
          Windows.
        </p>
        <div className="row">
          <a className="btn" href="/schedule">
            Schedule a call
          </a>
          <a href="/use-cases">See use cases</a>
        </div>
      </section>
    </Site>
  );
}
