import { Site } from "@/components/site";
export default function Home() {
  return (
    <Site home>
      <section className="sun hero text-center">
        <div className="wrap">
          <h1>
            Run builds and tests
            <br />
            <em className="font-serif">on your own hardware.</em>
          </h1>
          <p>
            Runner turns the computers and servers you already own into a
            private build and test network. No per-minute fees.
          </p>
          <div className="row justify-center">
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
          ].map(([title, text]) => (
            <div key={title}>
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
