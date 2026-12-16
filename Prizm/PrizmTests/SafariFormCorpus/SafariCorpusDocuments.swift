extension SafariCorpusForm {
    static let documents: [SafariCorpusForm] = [
        .init("document", "SSN, one box", "en-US", #"""
            <form><label>Social Security Number<input x="ssn" name=ssn placeholder="XXX-XX-XXXX" maxlength=11></label><label>Date of birth<input x="bday" name=dateOfBirth></label></form>
            """#),
        .init("document", "SSN in three parts", "en-US", #"""
            <form><div><span>Social Security Number</span><input x="ssn" name=ssn1 maxlength=3 size=3> - <input x="ssn" type=password name=ssn2 maxlength=2 size=2> - <input x="ssn" name=ssn3 maxlength=4 size=4></div><label>Account number<input x="-" name=accountNumber></label></form>
            """#),
        .init("document", "last four of the SSN", "en-US", #"""
            <h1>Find your account</h1><form><label>Last name<input x="family-name" name=lname></label><label>Last 4 digits of your SSN<input x="ssn-last4" name=last4 maxlength=4></label><label>ZIP code<input x="postal-code" name=zip></label></form>
            """#),
        .init("document", "passport", #"""
            <h3>Passport details</h3><form><label>Passport number<input x="passport-number" name=passportNo></label><label>Issuing country<select x="document-country" name=issuer><option value=KR>South Korea</option><option value=US>United States</option><option value=DE>Germany</option><option value=FR>France</option></select></label><label>Nationality<select x="nationality" name=nationality><option value=KR>South Korea</option><option value=US>United States</option><option value=DE>Germany</option><option value=FR>France</option></select></label><label>Date of issue<input x="document-issued" name=issued placeholder="DD/MM/YYYY"></label><label>Expiry date<input x="document-expiry" name=expiry placeholder="DD/MM/YYYY"></label></form>
            """#),
        .init("document", "passport section, bare labels", #"""
            <form><fieldset><legend>Passport</legend><label>Number<input x="passport-number" name=pn></label><label>Valid until<input x="document-expiry" name=pv></label></fieldset><fieldset><legend>Visa</legend><label>Reference number<input x="-" name=vn></label></fieldset></form>
            """#),
        .init("document", "Korean passport", "ko", #"""
            <form><label>여권번호<input x="passport-number" name=ppNo></label><label>영문 성<input x="family-name" name=engLast></label><label>영문 이름<input x="given-name" name=engFirst></label><label>여권 만료일<input x="document-expiry" name=ppExp placeholder=YYYY-MM-DD></label><label>발급국가<input x="document-country" name=ppNation></label></form>
            """#),
        .init("document", "driver’s licence", "en-US", #"""
            <form><label>Driver’s license number<input x="license-number" name=dlNumber></label><label>License state<select x="document-country" name=dlState><option value=CA>California</option><option value=NY>New York</option></select></label><label>License plate<input x="-" name=plate></label></form>
            """#),
        .init("document", "Korean resident number", "ko", #"""
            <form><table><tr><th>성명</th><td><input x="name" name=nm></td></tr><tr><th>주민등록번호</th><td><input x="kr-rrn" name=jumin1 maxlength=6> - <input x="kr-rrn" type=password name=jumin2 maxlength=7></td></tr></table></form>
            """#),
        .init("document", "Korean or foreigner number", "ko", #"""
            <form><label>주민등록번호 또는 외국인등록번호<input x="national-ambiguous" name=regno maxlength=13></label><label>운전면허번호<input x="license-number" name=licNo></label><label>암호일련번호<input x="kr-license-serial" name=licSerial></label></form>
            """#),
        .init("document", "My Number in three boxes", "ja", #"""
            <form><div><p>個人番号（マイナンバー）</p><input x="jp-my-number" name=mn1 maxlength=4 size=4><input x="jp-my-number" name=mn2 maxlength=4 size=4><input x="jp-my-number" name=mn3 maxlength=4 size=4></div><label>在留カード番号<input x="jp-residence-card" name=zairyu maxlength=12></label><label>在留カードの有効期限<input x="document-expiry" name=zexp></label></form>
            """#),
        .init("document", "Japanese licence", "ja", #"""
            <form><label>運転免許証番号<input x="license-number" name=menkyo maxlength=12></label><label>交付年月日<input x="document-issued" name=kofu></label><label>有効期限<input x="document-expiry" name=kigen></label></form>
            """#),
        .init("document", "German ID", "de", #"""
            <form><label>Reisepassnummer<input x="passport-number" name=pass></label><label>Ausstellungsdatum<input x="document-issued" name=ausgestellt placeholder="TT.MM.JJJJ"></label><label>Gültig bis<input x="document-expiry" name=gueltig placeholder="TT.MM.JJJJ"></label><label>Staatsangehörigkeit<input x="nationality" name=staat></label><label>Personalausweisnummer<input x="national-ambiguous" name=ausweis></label></form>
            """#),
        .init("document", "numbers that are none", #"""
            <form><label>Order number<input x="-" name=orderNumber></label><label>Student ID number<input x="-" name=studentId></label><label>Gift card number<input x="-" name=giftCard maxlength=19></label><label>Membership number<input x="-" name=membershipNumber></label><label>Policy number<input x="-" name=policyNo></label></form>
            """#),
    ]

    static let travel: [SafariCorpusForm] = [
        .init("travel", "two passengers", #"""
            <form><h3>Passenger 1</h3><label>Title<select x="honorific-prefix" name="passengers[0][title]"><option>Mr</option><option>Ms</option></select></label><label>Given names<input x="given-name" name="passengers[0][givenName]"></label><label>Surname<input x="family-name" name="passengers[0][surname]"></label><label>Passport number<input x="passport-number" name="passengers[0][passport]"></label><label>Passport expiry date<input x="document-expiry" name="passengers[0][passportExpiry]"></label><label>Frequent flyer number<input x="-" name="passengers[0][ffn]"></label>
            <h3>Passenger 2</h3><label>Title<select x="honorific-prefix!" name="passengers[1][title]"><option>Mr</option><option>Ms</option></select></label><label>Given names<input x="given-name!" name="passengers[1][givenName]"></label><label>Surname<input x="family-name!" name="passengers[1][surname]"></label><label>Passport number<input x="passport-number!" name="passengers[1][passport]"></label><label>Passport expiry date<input x="document-expiry!" name="passengers[1][passportExpiry]"></label>
            <h3>Contact details</h3><label>Email<input x="email" name=contactEmail></label><label>Mobile phone<input x="tel" name=contactPhone></label></form>
            """#),
        .init("travel", "Korean booking", "ko", #"""
            <form><h4>탑승객 1</h4><input x="family-name" name=pax1Last placeholder="영문 성"><input x="given-name" name=pax1First placeholder="영문 이름"><input x="bday" name=pax1Birth placeholder="생년월일 (YYYYMMDD)" maxlength=8><h4>탑승객 2</h4><input x="family-name!" name=pax2Last placeholder="영문 성"><input x="given-name!" name=pax2First placeholder="영문 이름"><input x="bday!" name=pax2Birth placeholder="생년월일 (YYYYMMDD)" maxlength=8></form>
            """#),
        .init("travel", "flight search and lookup", #"""
            <form id=search-flights><label>From<input x="-" name=origin placeholder="Departure city"></label><label>Destination<input x="-" name=destination></label><label>Departure date<input x="-" type=date name=depart></label><label>Return date<input x="-" type=date name=return></label></form>
            <form id=manage><label>Booking reference<input x="-" name=pnr></label><label>Last name<input x="family-name" name=pnrName></label></form>
            """#),
        .init("travel", "hotel guest", #"""
            <form><label>Guest name<input x="name" name=guest></label><label>Email<input x="email" name=email></label><label>Check-in<input x="-" type=date name=in></label><label>Special requests<textarea x="-" name=req></textarea></label><label>Country of residence<input x="country" name=residence></label></form>
            """#),
    ]
}
