{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE LambdaCase #-}

module WhoisTest where

import Control.Monad (replicateM)
import Data.ByteString.Char8 (ByteString)
import qualified Data.ByteString.Char8 as BS
import Data.Either (isRight)
import Data.Foldable (for_)
import Data.IORef (IORef, atomicModifyIORef', modifyIORef', newIORef, readIORef)
import Data.List (intercalate)
import Data.Word (Word8)

import Hedgehog
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range

import Test.Hspec

import Network.Socket (HostName)
import Network.Whois

spec_whoisServerFor :: Spec
spec_whoisServerFor =
  describe "whoisServerFor" $ do
    it "uses ARIN for IP addresses" $
      for_ ["0.0.0.0", "127.0.0.1", "255.255.255.255"] $ \addr ->
        whoisServerFor addr `shouldBe`
          Right arinWhoisServer

    it "fails on invalid IPv4 address ranges" $
      for_ ["0.0.0", "-1.0.0.0", "256.0.0.0"] $ \badAddr ->
        whoisServerFor badAddr `shouldBe` Left InvalidAddress

    it "is case-insensitive" $
      whoisServerFor "x.com" `shouldBe` whoisServerFor "X.COM"

    it "accepts hyphens inside domain labels" $
      whoisHostName <$> whoisServerFor "foo-bar.com"
        `shouldBe` Right "whois.verisign-grs.com"

    for_ ["foo", "bar", "baz"] $ \tld ->
      it ("uses IANA's WHOIS server for " <> tld <> " TLD") $
        whoisServerFor tld `shouldBe` Right ianaWhoisServer

    for_ ["foo", "bar", "baz"] $ \tld ->
      it ("handles IANA's " <> tld <> " TLD") $
        whoisHostName <$> whoisServerFor ("x." <> tld)
          `shouldBe` Right ("whois.nic." <> tld)

    for_ tldServList $ \(tld, expected) ->
      it ("handles " <> tld <> " from 'tld_serv_list'") $ case expected of
        Right _ -> whoisServerFor ("x" <> tld) `shouldSatisfy` isRight
        Left err -> whoisServerFor ("x" <> tld) `shouldBe` Left err

    it "fails for TLDs with 'NONE' as WHOIS server" $
      for_ [ ".mil", ".ad", ".al", ".ao", ".aq", ".bf", ".bh", ".bs", ".bv"
           , ".cg", ".ck", ".cw", ".dj", ".eg", ".er", ".et", ".fk", ".gb"
           , ".gn", ".jm", ".kh", ".km", ".kp", ".lr", ".mc", ".mh", ".mm"
           , ".mp", ".mv", ".ne", ".pg", ".gov.ph", ".sd", ".sj", ".sr", ".sz"
           , ".bl.uk", ".british-library.uk", ".icnet.uk", ".jet.uk", ".mod.uk"
           , ".nhs.uk", ".nls.uk", ".parliament.uk", ".police.uk", ".va", ".ye"
           , ".za", ".zw"
           ] $ \tld ->
        whoisServerFor ("x" <> tld) `shouldBe` Left NoWhoisServer

    it "uses 'domain ' query prefix for 'VERISIGN' WHOIS servers" $
      for_ ["x.com", "x.net", "x.jobs", "x.cc", "x.tv"] $ \domain ->
        whoisQuery <$> whoisServerFor domain `shouldBe` Right "domain "

    it "fails for TLDs with 'WEB'-only WHOIS lookup" $
      for_ [ ".az", ".ba", ".bb", ".bd", ".bt", ".cu", ".cv", ".cy", ".es"
           , ".gm", ".gr", ".gt", ".gu", ".gw", ".jo", ".lb", ".mo", ".mt"
           , ".ni", ".np", ".nr", ".pa", ".edu.ph", ".ph", ".pk", ".pn"
           , ".py", ".sv", ".tj", ".tt", ".com.uy", ".vi", ".vn"
           ] $ \tld ->
                 whoisServerFor ("x" <> tld) `shouldSatisfy` isWebOnly

    -- TODO: Support .ip6.arpa, .in-addr.arpa, AFILIAS addresses
    for_ ["x.ip6.arpa", "x.in-addr.arpa", "x.bz"] $ \addr ->
      it ("reports " <> addr <> " as unsupported") $
        whoisServerFor addr `shouldBe` Left UnsupportedWhoisServer

    -- TODO: Test that it doesn't work for invalid domain names
    -- TODO: Test that it works for punycode
    -- TODO: Test that it works for Unicode

spec_whois1With :: Spec
spec_whois1With =
  describe "whois1With" $ do
    it "reads a response split across chunks and sends the query" $ do
      chunks <- newIORef ["first ", "second"]
      sent <- newIORef []
      result <- whois1With (mockConnector chunks sent) "example.com" testServer
      result `shouldBe` Just "first second"
      requests <- readIORef sent
      requests `shouldBe` ["domain example.com\r\n"]

    it "returns Nothing when the connector cannot connect" $ do
      result <- whois1With (\_ _ -> pure Nothing) "example.com" testServer
      result `shouldBe` Nothing

    it "returns Nothing when the exchange fails" $ do
      let conn = Connection
            { sendQuery = \_ -> ioError (userError "send failed")
            , receiveChunk = pure BS.empty
            , closeConnection = pure ()
            }
      result <- whois1With (\_ _ -> pure (Just conn)) "example.com" testServer
      result `shouldBe` Nothing

    it "reports network failures through runWhoisClientWith" $ do
      result <- runWhoisClientWith (\_ _ -> pure Nothing) "example.com" testServer
      result `shouldBe` Left NetworkError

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
    got <- evalEither (whoisServerFor ip4)
    got === arinWhoisServer

ip4Gen :: Gen HostName
ip4Gen = intercalate "." . map show <$> replicateM 4 partGen
  where
    partGen :: Gen Word8
    partGen = Gen.integral Range.linearBounded

isWebOnly :: Either WhoisError a -> Bool
isWebOnly (Left (WebOnlyWhoisServer _)) = True
isWebOnly _ = False
