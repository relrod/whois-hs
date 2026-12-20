{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE LambdaCase #-}

module WhoisTest where

import Control.Monad (replicateM)
import qualified Data.ByteString as BS
import Data.ByteString (ByteString)
import Data.Foldable (for_)
import Data.IORef (IORef, atomicModifyIORef', modifyIORef', newIORef, readIORef)
import Data.List (intercalate)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word8)

import Hedgehog
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range

import Test.Hspec

import Network.Whois

spec_whoisServerFor :: Spec
spec_whoisServerFor =
  describe "whoisServerFor" $ do
    it "uses ARIN for IP addresses" $
      for_ (["0.0.0.0", "127.0.0.1", "255.255.255.255"] :: [Text]) $ \addr ->
        whoisServerFor addr `shouldBe`
          Right (WhoisServer "whois.arin.net" 43 "n + ")

    it "fails on invalid IPv4 address ranges" $
      for_ (["0.0.0", "-1.0.0.0", "256.0.0.0"] :: [Text]) $ \badAddr ->
        whoisServerFor badAddr `shouldBe` Left InvalidAddress

    it "is case-insensitive" $
      whoisServerFor "x.com" `shouldBe` whoisServerFor "X.COM"

    it "accepts hyphens inside domain labels" $
      whoisHostName <$> whoisServerFor "foo-bar.com"
        `shouldBe` Right "whois.verisign-grs.com"

    for_ (["foo", "bar", "baz"] :: [Text]) $ \tld ->
      it ("uses IANA's WHOIS server for " <> T.unpack tld <> " TLD") $
        whoisServerFor tld `shouldBe`
          Right (WhoisServer "whois.iana.org" 43 "")

    for_ (["foo", "bar", "baz"] :: [Text]) $ \tld ->
      it ("handles IANA's " <> T.unpack tld <> " TLD") $
        whoisHostName <$> whoisServerFor ("x." <> tld)
          `shouldBe` Right ("whois.nic." <> T.unpack tld)

    it "fails for TLDs with 'NONE' as WHOIS server" $
      for_ ([ ".mil", ".info", ".jobs", ".mobi", ".pro", ".travel", ".al"
             , ".aq", ".bs", ".bv", ".cf", ".cg", ".ck", ".cw"
             , ".dj", ".eg", ".er", ".et", ".fk", ".gb", ".gu"
             , ".jm", ".kh", ".km", ".kp", ".lr", ".mh", ".mp"
             , ".mv", ".ne", ".gov.ph", ".sj", ".sz", ".mil.uk", ".mod.uk"
             , ".nhs.uk", ".parliament.uk", ".va", ".zw", ".xn--mgbai9azgqp6j"
             , ".xn--mgbc0a9azcg", ".xn--mgbcpq6gpa1a", ".xn--mgbpl2fh"
             , ".xn--ygbi2ammx"
             ] :: [Text]) $ \tld ->
        whoisServerFor ("x" <> tld) `shouldBe` Left NoWhoisServer

    it "uses 'domain ' query prefix for 'VERISIGN' WHOIS servers" $
      for_ (["x.com", "x.net", "x.cc"] :: [Text]) $ \domain ->
        whoisQuery <$> whoisServerFor domain `shouldBe` Right "domain "

    it "fails for TLDs with 'WEB'-only WHOIS lookup" $
      for_ ([ ".ao", ".gov.az", ".az", ".ba", ".bb", ".bd", ".bt"
             , ".cu", ".cy", ".es", ".gm", ".gq", ".gr", ".gt"
             , ".gw", ".jo", ".mo", ".ni", ".np", ".nr", ".pa"
             , ".edu.ph", ".ph", ".pn", ".ps", ".py", ".sv", ".tj"
             , ".tt", ".com.uy", ".gub.uy", ".mil.uy", ".uy", ".vn", ".alt.za"
             , ".edu.za", ".xn--54b7fta0cc", ".xn--mgbayh7gpa", ".xn--mix891f"
             , ".xn--node", ".xn--qxam"
             ] :: [Text]) $ \tld ->
                 whoisServerFor ("x" <> tld) `shouldSatisfy` isWebOnly

    it "handles 'RECURSIVE' WHOIS servers" $
      for_ (["x.bz", "x.lc", "x.me", "x.pr", "x.tv", "x.vc"] :: [Text]) $ \domain ->
        case whoisServerFor domain of
          Right _ -> pure ()
          Left err -> expectationFailure ("unexpected error: " <> show err)

    -- TODO: Support .ip6.arpa, .in-addr.arpa, AFILIAS addresses
    for_ (["x.ip6.arpa", "x.in-addr.arpa"] :: [Text]) $ \addr ->
      it ("reports " <> T.unpack addr <> " as unsupported") $
        whoisServerFor addr `shouldBe` Left UnsupportedWhoisServer

spec_queryServerWith :: Spec
spec_queryServerWith =
  describe "queryServerWith" $ do
    it "reads a response split across chunks and sends the query" $ do
      chunks <- newIORef ["first ", "second"]
      sent <- newIORef []
      result <- queryServerWith (mockConnector chunks sent) testServer "example.com"
      result `shouldBe` Right (WhoisResult "first second" Nothing)
      requests <- readIORef sent
      requests `shouldBe` ["domain example.com\r\n"]

    it "parses a referral server from the response" $ do
      chunks <- newIORef
        ["Domain Name: EXAMPLE.COM\r\n"
        , "Registrar WHOIS Server: whois.registrar.example\r\n"
        ]
      sent <- newIORef []
      result <- queryServerWith (mockConnector chunks sent) testServer "example.com"
      result `shouldBe` Right (WhoisResult
        "Domain Name: EXAMPLE.COM\r\nRegistrar WHOIS Server: whois.registrar.example\r\n"
        (Just (WhoisServer "whois.registrar.example" 43 "")))

    it "reports network failure when the connector cannot connect" $ do
      result <- queryServerWith
        (\_ _ -> pure Nothing)
        testServer
        "example.com"
      result `shouldSatisfy` isNetworkError

    it "reports network failure when the exchange fails" $ do
      let conn = Connection
            { sendQuery = \_ -> ioError (userError "send failed")
            , receiveChunk = pure BS.empty
            , closeConnection = pure ()
            }
      result <- queryServerWith
        (\_ _ -> pure (Just conn))
        testServer
        "example.com"
      result `shouldSatisfy` isNetworkError

mockConnector
  :: IORef [ByteString]
  -> IORef [ByteString]
  -> Connector
mockConnector chunks sent _host _port = pure $ Just Connection
  { sendQuery = \bytes -> modifyIORef' sent (bytes :)
  , receiveChunk = atomicModifyIORef' chunks $ \case
      [] -> ([], BS.empty)
      chunk : rest -> (rest, chunk)
  , closeConnection = pure ()
  }

testServer :: WhoisServer
testServer = WhoisServer "whois.example" 43 "domain "

hprop_whoisServerFor_uses_ARIN_for_IP_Addresses :: Property
hprop_whoisServerFor_uses_ARIN_for_IP_Addresses =
  property $ do
    ip4 <- forAll ip4Gen
    case whoisServerFor ip4 of
      Right server -> server === WhoisServer "whois.arin.net" 43 "n + "
      Left err -> annotateShow err >> failure

ip4Gen :: Gen Text
ip4Gen = T.pack . intercalate "." . map show <$> replicateM 4 partGen
  where
    partGen :: Gen Word8
    partGen = Gen.integral Range.linearBounded

isWebOnly :: Either WhoisError a -> Bool
isWebOnly (Left (WebOnlyWhoisServer _)) = True
isWebOnly _ = False

isNetworkError :: Either WhoisError a -> Bool
isNetworkError (Left (NetworkError _)) = True
isNetworkError _ = False
