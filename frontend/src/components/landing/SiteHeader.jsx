import BrandMark from '../BrandMark.jsx'
import './SiteHeader.css'

export default function SiteHeader() {
  return (
    <header className="header">
      <div className="brand">
        <BrandMark size={25} className="brand__mark" />
        <span className="brand__word">
          CYBER<span className="brand__word-accent">TRIAGE</span>
        </span>
      </div>
    </header>
  )
}
